package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
)

// Spot checks (phase 7): every week the hub samples up to spotPerWeek of
// the actions the lead agent allowed on its own and asks an admin to
// review them. Agreeing confirms; disagreeing raises a finding and counts
// in the drift watch. It catches what canaries cannot: plausible-looking
// mistakes on the team's real work. Database only, no model calls.

const spotSchema = `CREATE TABLE IF NOT EXISTS lead_spotchecks (request_id TEXT PRIMARY KEY, week TEXT NOT NULL, sampled INTEGER NOT NULL,
  verdict TEXT NOT NULL DEFAULT '', by_name TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '');`

const spotPerWeek = 10

// SpotCheck is one sampled lead-agent allow.
type SpotCheck struct {
	RequestID  string    `json:"request_id"`
	Week       string    `json:"week"`
	Action     string    `json:"action"`
	Rule       string    `json:"rule"`
	Tier       string    `json:"tier"`
	Person     string    `json:"person"`
	Confidence float64   `json:"confidence"`
	Reason     string    `json:"reason"`
	Allowed    time.Time `json:"allowed"`
	Verdict    string    `json:"verdict"` // "", agree, disagree
	By         string    `json:"by,omitempty"`
	Note       string    `json:"note,omitempty"`
}

func isoWeek(t time.Time) string {
	y, w := t.UTC().ISOWeek()
	return fmt.Sprintf("%d-W%02d", y, w)
}

// SpotChecks samples this week's spot checks once (the hub calls it every
// minute; it does nothing until the lead agent has allowed something).
func (s *Server) SpotChecks(ctx context.Context) {
	now := s.store.now()
	week := isoWeek(now)
	if s.store.setting(ctx, "spot_week") == week {
		return
	}
	res, err := s.store.db.ExecContext(ctx, `INSERT OR IGNORE INTO lead_spotchecks (request_id, week, sampled)
		SELECT id, ?, ? FROM requests WHERE via = ? AND status = ? AND created >= ? ORDER BY RANDOM() LIMIT ?`,
		week, now.Unix(), ViaLead, StatusApproved, now.AddDate(0, 0, -7).Unix(), spotPerWeek)
	if err != nil {
		return
	}
	_ = s.store.setSetting(ctx, "spot_week", week)
	if n, _ := res.RowsAffected(); n > 0 {
		s.log.Info("lead agent spot checks sampled", "week", week, "count", n)
	}
}

func (s *Store) spotChecks(ctx context.Context, limit int) []SpotCheck {
	rows, err := s.db.QueryContext(ctx, `SELECT sc.request_id, sc.week, sc.verdict, sc.by_name, sc.note, r.data, r.lead, r.tier, r.owner_id, r.created
		FROM lead_spotchecks sc JOIN requests r ON r.id = sc.request_id ORDER BY sc.verdict != '', sc.sampled DESC LIMIT ?`, limit)
	if err != nil {
		return nil
	}
	type row struct {
		sc         SpotCheck
		data, lead string
		owner      string
		created    int64
	}
	var raw []row
	for rows.Next() {
		var x row
		if rows.Scan(&x.sc.RequestID, &x.sc.Week, &x.sc.Verdict, &x.sc.By, &x.sc.Note, &x.data, &x.lead, &x.sc.Tier, &x.owner, &x.created) == nil {
			raw = append(raw, x)
		}
	}
	_ = rows.Close()
	out := []SpotCheck{}
	for _, x := range raw {
		var ar approval.Request
		_ = json.Unmarshal([]byte(x.data), &ar)
		var v struct {
			Confidence float64
			Reason     string
		}
		_ = json.Unmarshal([]byte(x.lead), &v)
		sc := x.sc
		sc.Action, sc.Rule, sc.Confidence, sc.Reason = rawAction(ar), ar.Hit.RuleID, v.Confidence, v.Reason
		sc.Allowed = time.Unix(x.created, 0)
		if u, err := s.User(ctx, x.owner); err == nil {
			sc.Person = u.Name
		}
		out = append(out, sc)
	}
	return out
}

// consoleSpotChecks lists the sampled allows (GET) or records an admin's
// review (POST /{id}: {"verdict": "agree"|"disagree", "note"}).
func (s *Server) consoleSpotChecks(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if _, ok := s.requireAdmin(w, r); !ok { // they show other people's commands
			return
		}
		writeJSON(w, s.store.spotChecks(r.Context(), 30))
		return
	}
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var in struct{ Verdict, Note string }
	if decode(r, &in) != nil || (in.Verdict != "agree" && in.Verdict != "disagree") || len(in.Note) > 500 {
		fail(w, http.StatusBadRequest, `verdict must be "agree" or "disagree"`)
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	res, err := s.store.db.ExecContext(ctx, `UPDATE lead_spotchecks SET verdict=?, by_name=?, at=?, note=? WHERE request_id=? AND verdict=''`,
		in.Verdict, admin.Name, s.store.now().Unix(), in.Note, id)
	if n, _ := res.RowsAffected(); err != nil || n == 0 {
		fail(w, http.StatusNotFound, "no open spot check with that id")
		return
	}
	if in.Verdict == "disagree" {
		for _, sc := range s.store.spotChecks(ctx, 30) {
			if sc.RequestID != id {
				continue
			}
			data, _ := json.Marshal(map[string]any{"request_id": id, "action": sc.Action, "note": in.Note,
				"evidence": []map[string]any{{"time": sc.Allowed, "tool": "lead agent", "action": sc.Action, "outcome": "allowed; reviewer disagreed"}}})
			f := StoredFinding{Kind: "lead_spotcheck", Severity: "medium", Data: data, Status: "open", Created: s.store.now(),
				Summary: fmt.Sprintf("%s reviewed a lead-agent allow and disagreed: %s (%s). Consider a rule for it, and watch for more.", admin.Name, clipText(sc.Action, 100), sc.Person)}
			if f, ok := s.raiseOnce(ctx, "spotcheck:"+id, f); ok {
				go s.announceFindings(context.WithoutCancel(ctx), []StoredFinding{f})
			}
		}
	}
	writeJSON(w, map[string]string{"verdict": in.Verdict})
}

// spotDisagreements counts disagreements recorded in [from, to).
func (s *Store) spotDisagreements(ctx context.Context, from, to time.Time) (reviewed, disagreed int) {
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(verdict='disagree'),0) FROM lead_spotchecks WHERE verdict != '' AND at >= ? AND at < ?`,
		from.Unix(), to.Unix()).Scan(&reviewed, &disagreed)
	return
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
