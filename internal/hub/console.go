package hub

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/notify"
	"github.com/EfraHdz-git/owlid/internal/policy"
)

// Console API: the team dashboard at /console. Visibility is enforced
// here: admins see the whole team; everyone else sees their own requests
// and the ones they may decide, and their own devices. People management
// is admin-only. All routes sit behind the passkey session and the
// same-origin check of /api/.

// visible reports whether u may see request r in the console.
func visible(u *User, r *Request) bool {
	return u.Role == "admin" || r.OwnerID == u.ID || MayDecide(u, r) == nil
}

// consoleRequest is a request with names resolved for display.
type consoleRequest struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	Tier      string    `json:"tier"`
	Rule      string    `json:"rule"`
	Message   string    `json:"message"`
	Action    string    `json:"action"`
	Tool      string    `json:"tool"`
	Agent     string    `json:"agent"`
	Project   string    `json:"project"`
	Owner     string    `json:"owner"`
	Device    string    `json:"device"`
	Approvers []string  `json:"approvers"`
	DecidedBy string    `json:"decided_by,omitempty"`
	Via       string    `json:"via,omitempty"`
	Created   time.Time `json:"created"`
	DecidedAt time.Time `json:"decided_at"`
	// Lead is the lead agent's verdict, when it triaged the request.
	Lead json.RawMessage `json:"lead,omitempty"`
	// CanDecide tells the viewer whether they may decide it; Why says who can.
	CanDecide bool   `json:"can_decide"`
	Why       string `json:"why,omitempty"`
	// Intent (the agent's claim) and Sees (Owlid's summary), in plain words.
	Intent  string `json:"intent,omitempty"`
	Sees    string `json:"sees,omitempty"`
	Explain string `json:"explain,omitempty"` // Owlid's assistant, in plain words
}

func (s *Server) consoleView(ctx context.Context, r *Request, names map[string]string, devices map[string]string) consoleRequest {
	var ar approval.Request
	_ = json.Unmarshal(r.Data, &ar)
	action := rawAction(ar) // the command, the paths, or a question with its options
	v := consoleRequest{ID: r.ID, Status: r.Status, Tier: r.Tier, Rule: ar.Hit.RuleID, Message: ar.Hit.Message, Action: action,
		Tool: ar.ToolCall.Tool, Agent: string(ar.ToolCall.Agent), Project: ar.ToolCall.Cwd, Owner: names[r.OwnerID],
		Device: devices[r.DeviceID], Approvers: r.Approvers, DecidedBy: cmp.Or(names["@"+r.DecidedBy], r.DecidedBy), Created: r.Created, DecidedAt: r.DecidedAt}
	v.Intent, v.Sees = ar.ToolCall.Intent, notify.Action(ar.ToolCall)
	v.Explain = leadExplain(r)
	if r.Status == StatusApproved || r.Status == StatusDenied {
		v.Via = r.Via
	}
	v.Lead = r.Lead
	return v
}

func (s *Server) nameMaps(ctx context.Context) (users map[string]string, devices map[string]string) {
	users, devices = map[string]string{}, map[string]string{}
	us, _ := s.store.Users(ctx)
	for _, u := range us {
		users[u.ID] = u.Display
		users["@"+u.Name] = u.Display // decisions record the login name
	}
	ds, _ := s.store.Devices(ctx, "")
	for _, d := range ds {
		devices[d.ID] = d.Name
	}
	return users, devices
}

// consoleRequests lists visible requests, newest first, with filters.
func (s *Server) consoleRequests(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	days, _ := strconv.Atoi(q.Get("days"))
	if days <= 0 || days > 365 {
		days = 30
	}
	all, err := s.store.queryRequests(r.Context(), `created>?`, time.Now().Add(-time.Duration(days)*24*time.Hour).Unix())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	names, devices := s.nameMaps(r.Context())
	out := []consoleRequest{}
	for i := len(all) - 1; i >= 0; i-- {
		req := all[i]
		if !visible(u, req) {
			continue
		}
		v := s.consoleView(r.Context(), req, names, devices)
		if req.Status == StatusOpen {
			switch err := MayDecide(u, req); {
			case err == nil:
				v.CanDecide = true
			case len(req.Approvers) == 0 && req.OwnerID != u.ID:
				v.Why = "Only " + v.Owner + " can decide this: it was escalated to them, not to approvers."
			default:
				v.Why = sentence(err.Error())
			}
		}
		if f := q.Get("status"); f != "" && v.Status != f {
			continue
		}
		if f := q.Get("tier"); f != "" && v.Tier != f {
			continue
		}
		if f := strings.ToLower(q.Get("q")); f != "" && !strings.Contains(strings.ToLower(v.Action+" "+v.Rule+" "+v.Owner+" "+v.Device+" "+v.DecidedBy), f) {
			continue
		}
		out = append(out, v)
		if len(out) >= 500 {
			break
		}
	}
	writeJSON(w, out)
}

// consoleOverview is the dashboard's first screen.
func (s *Server) consoleOverview(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	all, err := s.store.queryRequests(ctx, `created>?`, time.Now().Add(-30*24*time.Hour).Unix())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	openByTier := map[string]int{}
	byStatus, byVia, byRule := map[string]int{}, map[string]int{}, map[string]int{}
	var waits []float64
	waitByVia := map[string][]float64{}
	today := startOfDay(time.Now(), r.URL.Query().Get("tz"))
	decidedToday := 0
	for _, req := range all {
		if !visible(u, req) {
			continue
		}
		byStatus[req.Status]++
		var ar approval.Request
		_ = json.Unmarshal(req.Data, &ar)
		byRule[ar.Hit.RuleID]++
		if req.Status == StatusOpen {
			openByTier[req.Tier]++
		}
		if req.Status == StatusApproved || req.Status == StatusDenied {
			byVia[req.Via]++
			secs := req.DecidedAt.Sub(req.Created).Seconds()
			waits = append(waits, secs)
			waitByVia[req.Via] = append(waitByVia[req.Via], secs)
			if req.DecidedAt.After(today) {
				decidedToday++
			}
		}
	}
	medianVia := map[string]float64{}
	for k, v := range waitByVia {
		medianVia[k] = median(v)
	}
	type ruleCount struct {
		Rule  string `json:"rule"`
		Count int    `json:"count"`
	}
	rules := []ruleCount{}
	for k, v := range byRule {
		rules = append(rules, ruleCount{k, v})
	}
	sort.Slice(rules, func(i, j int) bool {
		return rules[i].Count > rules[j].Count || (rules[i].Count == rules[j].Count && rules[i].Rule < rules[j].Rule)
	})
	if len(rules) > 8 {
		rules = rules[:8]
	}

	devs, _ := s.store.Devices(ctx, map[bool]string{true: "", false: u.ID}[u.Role == "admin"])
	silent := 0
	for _, d := range devs {
		if time.Since(d.LastSeen) > 24*time.Hour {
			silent++
		}
	}
	roster := map[string]any{"version": 0, "pending": true}
	if sr, v, _ := s.store.LatestRoster(ctx); sr != nil {
		var cur Roster
		_ = json.Unmarshal(sr.Roster, &cur)
		draft, _ := s.draftRoster(ctx)
		roster = map[string]any{"version": v, "signer": sr.Signer, "issued": cur.Issued, "pending": !sameEntries(cur, draft)}
	}
	writeJSON(w, map[string]any{
		"me":           map[string]any{"name": u.Name, "display": u.Display, "role": u.Role, "groups": u.Groups, "away": s.store.Away(ctx)[u.ID]},
		"open_by_tier": openByTier, "by_status": byStatus, "by_via": byVia, "top_rules": rules,
		"decided_today": decidedToday, "median_seconds": median(waits), "median_seconds_by_via": medianVia,
		"devices": len(devs), "silent_devices": silent, "roster": roster, "window_days": 30,
	})
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// consoleDevices lists devices with owner and audit state (admins: all).
func (s *Server) consoleDevices(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	ds, err := s.store.Devices(r.Context(), map[bool]string{true: "", false: u.ID}[u.Role == "admin"])
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	names, _ := s.nameMaps(r.Context())
	type view struct {
		Device
		Owner   string         `json:"owner"`
		Audit   AuditState     `json:"audit"`
		Posture *DevicePosture `json:"posture,omitempty"`
		Stopped *Stop          `json:"stopped,omitempty"`
	}
	out := []view{}
	for _, d := range ds {
		st, _ := s.store.AuditHead(r.Context(), d.ID)
		out = append(out, view{Device: d, Owner: names[d.UserID], Audit: st, Posture: s.store.posture(r.Context(), d.ID), Stopped: s.store.controls(r.Context(), d.ID).Device})
	}
	writeJSON(w, out)
}

// consoleRevokeDevice revokes a device (its owner or an admin).
func (s *Server) consoleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	ds, _ := s.store.Devices(r.Context(), "")
	for _, d := range ds {
		if d.ID == r.PathValue("id") && (u.Role == "admin" || d.UserID == u.ID) {
			if err := s.store.RevokeDevice(r.Context(), d.ID); err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			s.log.Info("device revoked", "device", d.ID, "name", d.Name, "by", u.Name)
			writeJSON(w, map[string]bool{"ok": true})
			return
		}
	}
	fail(w, http.StatusNotFound, "no such device")
}

// consolePolicy shows each built-in profile as laptops enforce it: the
// built-in pack merged with the profile, with routes resolved.
func (s *Server) consolePolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	type rule struct {
		ID        string   `json:"id"`
		Decision  string   `json:"decision"`
		Tier      string   `json:"tier"`
		Message   string   `json:"message"`
		Approvers []string `json:"approvers,omitempty"`
	}
	out := map[string][]rule{}
	for _, name := range policy.Profiles() {
		prof, err := policy.Profile(name)
		if tp, terr := s.store.teamProfile(r.Context(), name); terr == nil && tp != nil { // the company's own
			if f, perr := policy.Parse([]byte(tp.YAML), "team:"+name); perr == nil {
				f.Locked = true
				prof, err = f, nil
			}
		}
		if err != nil {
			continue
		}
		p, err := policy.Merge(policy.Builtin(), prof)
		if err != nil {
			continue
		}
		for _, ru := range p.Rules {
			out[name] = append(out[name], rule{ID: ru.ID, Decision: string(ru.Decision), Tier: string(ru.Tier), Message: ru.Message, Approvers: ru.Approvers})
		}
	}
	writeJSON(w, out)
}

// sentence capitalizes a message and ends it with a period.
func sentence(m string) string {
	if m == "" {
		return m
	}
	m = strings.ToUpper(m[:1]) + m[1:]
	if !strings.HasSuffix(m, ".") {
		m += "."
	}
	return m
}

// startOfDay is midnight of now's day for a viewer whose clock is tzOffset
// minutes behind UTC (JavaScript's getTimezoneOffset: 360 in Mexico City);
// without one, midnight UTC.
func startOfDay(now time.Time, tzOffset string) time.Time {
	off, err := strconv.Atoi(tzOffset)
	if err != nil || off < -14*60 || off > 14*60 {
		off = 0
	}
	shift := time.Duration(off) * time.Minute
	return now.Add(-shift).Truncate(24 * time.Hour).Add(shift)
}
