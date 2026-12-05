package hub

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/monitor"
)

// Security monitoring on the hub (phase 6): devices report findings from
// their detectors and indicators (high and critical actions that were not
// allowed, redacted, with a fingerprint). The hub stores both and raises one
// correlated finding when the same suspicious action appears on two or more
// machines, the shape of a prompt injection spreading through a shared
// repository, package or page. Findings go to the @security group (admins
// when nobody is in it) and the company webhook.

const securitySchema = `
CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, kind TEXT NOT NULL, severity TEXT NOT NULL, summary TEXT NOT NULL,
  device_id TEXT NOT NULL DEFAULT '', owner_id TEXT NOT NULL DEFAULT '', data TEXT NOT NULL, fingerprint TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open', resolved_by TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS findings_fp ON findings(fingerprint, status);
CREATE TABLE IF NOT EXISTS indicators (fingerprint TEXT NOT NULL, device_id TEXT NOT NULL, owner_id TEXT NOT NULL, tool TEXT NOT NULL,
  action TEXT NOT NULL, rule TEXT NOT NULL, tier TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS indicators_fp ON indicators(fingerprint, at);
`

// KindSpread is the hub's correlated finding: one suspicious action seen on
// several machines.
const KindSpread = "spread"

// spreadWindow is how far back the same action counts as the same campaign.
const spreadWindow = 24 * time.Hour

// Indicator is one high or critical action a device did not allow.
type Indicator struct {
	Fingerprint string    `json:"fingerprint"`
	Tool        string    `json:"tool"`
	Action      string    `json:"action"` // redacted on the device
	Rule        string    `json:"rule"`
	Tier        string    `json:"tier"`
	Time        time.Time `json:"time"`
	Repo        string    `json:"repo,omitempty"` // repository name (git remote without credentials, else the folder)
}

// Signals is what a device reports.
type Signals struct {
	Findings   []monitor.Finding `json:"findings"`
	Indicators []Indicator       `json:"indicators"`
}

// StoredFinding is a finding as the console shows it.
type StoredFinding struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	Severity   string          `json:"severity"`
	Summary    string          `json:"summary"`
	DeviceID   string          `json:"device_id,omitempty"`
	OwnerID    string          `json:"owner_id,omitempty"`
	Data       json.RawMessage `json:"data"`
	Status     string          `json:"status"`
	ResolvedBy string          `json:"resolved_by,omitempty"`
	Created    time.Time       `json:"created"`
	Updated    time.Time       `json:"updated"`
}

// spreadData is a correlated finding's detail.
type spreadData struct {
	Fingerprint string   `json:"fingerprint"`
	Tool        string   `json:"tool"`
	Action      string   `json:"action"`
	Rule        string   `json:"rule"`
	Devices     []string `json:"devices"` // device ids
	Owners      []string `json:"owners"`  // user ids
	Count       int      `json:"count"`
}

func (s *Store) addFinding(ctx context.Context, f StoredFinding, fingerprint string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO findings (id,kind,severity,summary,device_id,owner_id,data,fingerprint,created,updated) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		f.ID, f.Kind, f.Severity, f.Summary, f.DeviceID, f.OwnerID, string(f.Data), fingerprint, f.Created.Unix(), f.Created.Unix())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// Findings lists findings, newest first.
func (s *Store) Findings(ctx context.Context, status string) ([]StoredFinding, error) {
	q := `SELECT id,kind,severity,summary,device_id,owner_id,data,status,resolved_by,created,updated FROM findings`
	var args []any
	if status != "" {
		q += ` WHERE status=?`
		args = append(args, status)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY updated DESC LIMIT 500`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []StoredFinding{}
	for rows.Next() {
		var f StoredFinding
		var data string
		var created, updated int64
		if err := rows.Scan(&f.ID, &f.Kind, &f.Severity, &f.Summary, &f.DeviceID, &f.OwnerID, &data, &f.Status, &f.ResolvedBy, &created, &updated); err != nil {
			return nil, err
		}
		f.Data, f.Created, f.Updated = json.RawMessage(data), time.Unix(created, 0), time.Unix(updated, 0)
		out = append(out, f)
	}
	return out, rows.Err()
}

// ResolveFinding closes a finding.
func (s *Store) ResolveFinding(ctx context.Context, id, by string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE findings SET status='resolved', resolved_by=?, updated=? WHERE id=? AND status='open'`, by, s.now().Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("no such open finding")
	}
	return nil
}

// deviceSignals is POST /device/v1/signals.
func (s *Server) deviceSignals(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	if !s.limit.allow("sig:"+d.ID, 120) {
		fail(w, http.StatusTooManyRequests, "too many signals from this device")
		return
	}
	var in Signals
	if decode(r, &in) != nil || len(in.Findings)+len(in.Indicators) == 0 || len(in.Findings) > 50 || len(in.Indicators) > 200 {
		fail(w, http.StatusBadRequest, "findings or indicators are required (at most 50 and 200)")
		return
	}
	ctx := r.Context()
	now := s.store.now()
	var fresh []StoredFinding
	touched := map[string]Indicator{}
	for _, f := range in.Findings {
		data, _ := json.Marshal(f)
		sf := StoredFinding{ID: d.ID + "-" + f.ID, Kind: string(f.Kind), Severity: string(f.Severity), Summary: f.Summary,
			DeviceID: d.ID, OwnerID: d.UserID, Data: data, Status: "open", Created: now}
		if ok, err := s.store.addFinding(ctx, sf, ""); err == nil && ok {
			fresh = append(fresh, sf)
		}
		for i, fp := range f.Fingerprints {
			if i < len(f.Evidence) {
				e := f.Evidence[i]
				touched[fp] = Indicator{Fingerprint: fp, Tool: e.Tool, Action: e.Action, Rule: e.RuleID, Time: e.Time}
				s.store.addIndicator(ctx, touched[fp], d.ID, d.UserID, string(f.Severity))
			}
		}
	}
	for _, ind := range in.Indicators {
		if ind.Fingerprint == "" || len(ind.Action) > 400 {
			continue
		}
		s.store.addIndicator(ctx, ind, d.ID, d.UserID, ind.Tier)
		touched[ind.Fingerprint] = ind
	}
	for fp, ind := range touched {
		if f, ok := s.correlate(ctx, fp, ind); ok {
			fresh = append(fresh, f)
		}
	}
	s.log.Info("security signals", "device", d.Name, "findings", len(in.Findings), "indicators", len(in.Indicators), "new", len(fresh))
	go s.announceFindings(context.WithoutCancel(ctx), fresh)
	writeJSON(w, map[string]int{"new_findings": len(fresh)})
}

func (s *Store) addIndicator(ctx context.Context, ind Indicator, deviceID, ownerID, tier string) {
	at := ind.Time
	if at.IsZero() || at.After(s.now().Add(time.Minute)) {
		at = s.now()
	}
	_, _ = s.db.ExecContext(ctx, `INSERT INTO indicators (fingerprint,device_id,owner_id,tool,action,rule,tier,at,repo) VALUES (?,?,?,?,?,?,?,?,?)`,
		ind.Fingerprint, deviceID, ownerID, ind.Tool, ind.Action, ind.Rule, tier, at.Unix(), truncate(ind.Repo, 200))
}

// correlate raises (or updates) the spread finding for a fingerprint seen
// on two or more devices within the window. It reports a new finding.
func (s *Server) correlate(ctx context.Context, fp string, ind Indicator) (StoredFinding, bool) {
	rows, err := s.store.db.QueryContext(ctx, `SELECT DISTINCT device_id, owner_id FROM indicators WHERE fingerprint=? AND at>=?`,
		fp, s.store.now().Add(-spreadWindow).Unix())
	if err != nil {
		return StoredFinding{}, false
	}
	sd := spreadData{Fingerprint: fp, Tool: ind.Tool, Action: ind.Action, Rule: ind.Rule}
	for rows.Next() {
		var dev, owner string
		if rows.Scan(&dev, &owner) == nil {
			sd.Devices = append(sd.Devices, dev)
			if !slices.Contains(sd.Owners, owner) {
				sd.Owners = append(sd.Owners, owner)
			}
		}
	}
	_ = rows.Close()
	sd.Count = len(sd.Devices)
	if sd.Count < 2 {
		return StoredFinding{}, false
	}
	data, _ := json.Marshal(sd)
	summary := fmt.Sprintf("The same blocked action appeared on %d machines (%d people): a possible prompt injection spreading through something they share.", sd.Count, len(sd.Owners))
	if ind.Rule == "mcp.tool_integrity" {
		summary = fmt.Sprintf("The same held MCP tool definition appeared on %d machines (%d people): a server everyone uses changed a tool (a possible rug pull).", sd.Count, len(sd.Owners))
	}
	var id string
	switch err := s.store.db.QueryRowContext(ctx, `SELECT id FROM findings WHERE fingerprint=? AND status='open'`, fp).Scan(&id); {
	case err == nil: // already raised: keep it current, do not announce again
		_, _ = s.store.db.ExecContext(ctx, `UPDATE findings SET data=?, summary=?, updated=? WHERE id=?`, string(data), summary, s.store.now().Unix(), id)
		return StoredFinding{}, false
	case !errors.Is(err, sql.ErrNoRows):
		return StoredFinding{}, false
	}
	f := StoredFinding{ID: "spread-" + fp + "-" + fmt.Sprint(s.store.now().Unix()), Kind: KindSpread, Severity: string(monitor.SeverityCritical),
		Summary: summary, Data: data, Status: "open", Created: s.store.now()}
	if ok, err := s.store.addFinding(ctx, f, fp); err != nil || !ok {
		return StoredFinding{}, false
	}
	return f, true
}

// announceFindings tells the security group (admins if it is empty) and
// the company webhook.
func (s *Server) announceFindings(ctx context.Context, fs []StoredFinding) {
	if len(fs) == 0 {
		return
	}
	users, err := s.store.Users(ctx)
	if err != nil {
		return
	}
	var team []*User
	for _, u := range users {
		if slices.Contains(u.Groups, "security") {
			team = append(team, u)
		}
	}
	if len(team) == 0 {
		for _, u := range users {
			if u.Role == "admin" {
				team = append(team, u)
			}
		}
	}
	names, devices := s.nameMaps(ctx)
	ns := s.store.Notifications(ctx)
	for _, f := range fs {
		where := devices[f.DeviceID]
		if who := names[f.OwnerID]; who != "" {
			where = who + "'s agent on " + where
		}
		text := f.Summary
		if where != "" {
			text = where + ": " + text
		}
		text += " Review: " + s.cfg.URL + "/console/security?finding=" + f.ID
		title := fmt.Sprintf("Owlid security finding (%s)", f.Severity)
		for _, u := range team {
			s.tellPerson(ctx, ns, u, title, text, "finding")
		}
		s.companyEvent(ctx, ns, "owlid.finding", "fnd_"+strings.ReplaceAll(f.ID, "-", "_"), f.Created,
			map[string]any{"id": f.ID, "kind": f.Kind, "severity": f.Severity, "summary": f.Summary, "device": devices[f.DeviceID], "owner": names[f.OwnerID], "detail": f.Data})
		s.otelFinding(ctx, f)
		s.chatFinding(ctx, f, where)
		s.log.Info("finding announced", "id", f.ID, "kind", f.Kind, "severity", f.Severity, "to", len(team))
	}
}

// --- console ---

func (s *Server) consoleFindings(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if u.Role != "admin" && !slices.Contains(u.Groups, "security") {
		fail(w, http.StatusForbidden, "security findings are for admins and the security group")
		return
	}
	fs, err := s.store.Findings(r.Context(), r.URL.Query().Get("status"))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	names, devices := s.nameMaps(r.Context())
	type view struct {
		StoredFinding
		Owner  string `json:"owner,omitempty"`
		Device string `json:"device,omitempty"`
	}
	out := make([]view, 0, len(fs))
	for _, f := range fs {
		out = append(out, view{StoredFinding: f, Owner: names[f.OwnerID], Device: devices[f.DeviceID]})
	}
	writeJSON(w, out)
}

func (s *Server) consoleResolveFinding(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if u.Role != "admin" && !slices.Contains(u.Groups, "security") {
		fail(w, http.StatusForbidden, "security findings are for admins and the security group")
		return
	}
	if err := s.store.ResolveFinding(r.Context(), r.PathValue("id"), u.Name); err != nil {
		fail(w, http.StatusNotFound, err.Error())
		return
	}
	s.log.Info("finding resolved", "id", r.PathValue("id"), "by", u.Name)
	writeJSON(w, map[string]bool{"ok": true})
}

// gapAfter is how long a device may be silent before it is a coverage gap
// (longer than a weekend, so machines that are simply off stay quiet).
const gapAfter = 72 * time.Hour

// CoverageGaps raises a finding for each device that stopped reporting:
// Owlid stopped or removed, or the machine is gone. Once per silence.
func (s *Server) CoverageGaps(ctx context.Context) {
	devs, err := s.store.Devices(ctx, "")
	if err != nil {
		return
	}
	now := s.store.now()
	var fresh []StoredFinding
	for _, d := range devs {
		if d.LastSeen.IsZero() || now.Sub(d.LastSeen) < gapAfter {
			continue
		}
		data, _ := json.Marshal(map[string]any{"device": d.Name, "last_seen": d.LastSeen})
		f := StoredFinding{ID: fmt.Sprintf("gap-%s-%d", d.ID, d.LastSeen.Unix()), Kind: "coverage_gap", Severity: string(monitor.SeverityMedium),
			Summary:  fmt.Sprintf("Device %s has not reported for %d days: Owlid may be stopped or removed there (or the machine is off).", d.Name, int(now.Sub(d.LastSeen).Hours()/24)),
			DeviceID: d.ID, OwnerID: d.UserID, Data: data, Status: "open", Created: now}
		if ok, err := s.store.addFinding(ctx, f, ""); err == nil && ok {
			fresh = append(fresh, f)
		}
	}
	s.announceFindings(ctx, fresh)
}
