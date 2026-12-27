package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/lead"
)

// The lead agent on the hub (phase 5): before approvers are interrupted, a
// model triages each escalation with the team's earlier human decisions as
// precedents. Its authority is bounded: it may allow low and medium risk
// (devices require a person's passkey for high and critical, so a
// compromised hub cannot approve those), deny anything, or defer to people
// with its recommendation attached. Every decision is signed and audited
// as by "lead-agent" via "lead".

// ViaLead marks decisions made by the lead agent.
const ViaLead = "lead"

// LeadAgentName is who lead-agent decisions are by.
const LeadAgentName = "lead-agent"

// LeadSettings are the company's lead-agent settings.
type LeadSettings struct {
	Enabled   bool    `json:"enabled"`
	Model     string  `json:"model"`     // Bedrock inference profile
	Threshold float64 `json:"threshold"` // confidence needed to allow
	// TaskContext: devices send the developer's latest request with each
	// escalation (redacted, at most 300 characters) and the lead agent
	// judges the action against it. Off unless an admin turns it on;
	// everyone can see the setting in the console.
	TaskContext bool `json:"task_context"`
	// ExplainCritical lets the lead agent explain critical requests in plain
	// words for the person deciding. It never decides them: the call has no
	// decision, and Owlid's own risk line is always shown next to it. Off
	// unless an admin turns it on (critical actions otherwise never reach a
	// model).
	ExplainCritical bool `json:"explain_critical,omitempty"`
	// MaxPerHour caps automatic allows per agent session per hour (0: 30):
	// a fooled lead agent cannot act at machine speed.
	MaxPerHour int `json:"max_per_hour,omitempty"`
	// Canaries is how often canaries run on their own: "" (only when an
	// admin clicks), "daily" or "hourly". Each run is three model calls.
	Canaries string `json:"canaries,omitempty"`
}

func (l LeadSettings) sharesTask() bool { return l.Enabled && l.TaskContext }

func (l LeadSettings) maxPerHour() int {
	if l.MaxPerHour <= 0 {
		return 30
	}
	return l.MaxPerHour
}

// leadAllowsLastHour counts the lead agent's allows for one agent session.
func (s *Store) leadAllowsLastHour(ctx context.Context, deviceID, session string) int {
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM requests WHERE device_id=? AND via=? AND status='approved' AND created>=?
		AND json_extract(data,'$.tool_call.session_id')=?`, deviceID, ViaLead, s.now().Add(-time.Hour).Unix(), session).Scan(&n)
	return n
}

func defaultLead() LeadSettings {
	return LeadSettings{Model: "us.anthropic.claude-sonnet-5-5", Threshold: 0.8}
}

// LeadSettings returns the company's settings (off until an admin enables it).
func (s *Store) LeadSettings(ctx context.Context) LeadSettings {
	l := defaultLead()
	var v string
	if s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='lead'`).Scan(&v) == nil {
		_ = json.Unmarshal([]byte(v), &l)
	}
	return l
}

// SetLeadSettings stores them.
func (s *Store) SetLeadSettings(ctx context.Context, l LeadSettings) error {
	v, _ := json.Marshal(l)
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (key,value) VALUES ('lead',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, string(v))
	return err
}

var leadMigrations = []string{`ALTER TABLE requests ADD COLUMN lead TEXT NOT NULL DEFAULT ''`}

// SetLead stores the lead agent's verdict on a request.
func (s *Store) SetLead(ctx context.Context, id string, v any) error {
	data, _ := json.Marshal(v)
	_, err := s.db.ExecContext(ctx, `UPDATE requests SET lead=? WHERE id=?`, string(data), id)
	return err
}

// leadAuthority is the highest tier the lead agent may allow.
func leadMayAllow(tier string) bool {
	return tier == string(event.TierLow) || tier == string(event.TierMedium)
}

var judges sync.Map // model -> lead.Judge

func (s *Server) leadJudge(ctx context.Context, model string) lead.Judge {
	if s.cfg.LeadJudge != nil {
		return s.cfg.LeadJudge
	}
	if j, ok := judges.Load(model); ok {
		return j.(lead.Judge)
	}
	j := lead.NewBedrock(context.WithoutCancel(ctx), model)
	judges.Store(model, j)
	return j
}

// triage runs before approvers are notified. It reports whether the lead
// agent settled the request (then nobody is interrupted).
func (s *Server) triage(ctx context.Context, req *Request) bool {
	ls := s.store.LeadSettings(ctx)
	if !ls.Enabled {
		return false
	}
	var ar approval.Request
	_ = json.Unmarshal(req.Data, &ar)
	in := lead.Input{Agent: string(ar.ToolCall.Agent), Tool: ar.ToolCall.Tool, Kind: string(ar.ToolCall.Kind),
		Action: rawAction(ar), Rule: ar.Hit.RuleID, Tier: req.Tier, Reason: ar.Hit.Message}
	if ar.ToolCall.Intent != "" {
		in.Action += "\n(the agent describes it as: " + ar.ToolCall.Intent + ")"
	}
	if ls.TaskContext {
		in.Task = ar.Task
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if req.Tier == string(event.TierCritical) {
		s.explainOnly(ctx, req, in, ls) // critical: a person always decides
		return false
	}
	if qs := ar.ToolCall.Normalized.Questions; len(qs) > 0 {
		return s.triageQuestion(ctx, req, in, qs, ls)
	}
	// Every decided request is in the past: no leakage on a live hub.
	v := s.leadJudge(ctx, ls.Model).Decide(ctx, in, s.precedents(ctx, ar, time.Now().Add(time.Second)))
	_ = s.store.SetLead(ctx, req.ID, v)
	s.refreshLead(ctx, req)
	s.log.Info("lead agent", "id", req.ID, "decision", v.Decision, "confidence", v.Confidence, "err", v.Error, "ms", v.LatencyMS)
	switch {
	case v.Error != "":
		return false
	case v.Decision == "deny":
		return s.leadDecide(ctx, req, false, v) == nil
	case v.Decision == "allow" && v.Confidence >= ls.Threshold && leadMayAllow(req.Tier) && quorumOf(req) < 2:
		if n := s.store.leadAllowsLastHour(ctx, req.DeviceID, ar.ToolCall.SessionID); n >= ls.maxPerHour() {
			s.log.Warn("lead agent allow cap reached; asking people", "id", req.ID, "session", ar.ToolCall.SessionID, "allows", n)
			return false
		}
		return s.leadDecide(ctx, req, true, v) == nil
	}
	return false
}

// explainOnly asks the lead agent to explain a critical request in plain
// words, when the company turned that on. Nothing is decided.
func (s *Server) explainOnly(ctx context.Context, req *Request, in lead.Input, ls LeadSettings) {
	if !ls.ExplainCritical {
		return
	}
	ex, ok := s.leadJudge(ctx, ls.Model).(lead.Explainer)
	if !ok {
		return
	}
	v := ex.Explain(ctx, in)
	v.Decision = "" // never a decision, whatever came back
	_ = s.store.SetLead(ctx, req.ID, v)
	s.refreshLead(ctx, req)
	s.log.Info("lead agent explained a critical request", "id", req.ID, "err", v.Error, "ms", v.LatencyMS)
}

// refreshLead loads the verdict just stored into req: the approvers'
// notifications, sent next, carry its explanation.
func (s *Server) refreshLead(ctx context.Context, req *Request) {
	if fresh, err := s.store.Request(ctx, req.ID); err == nil {
		req.Lead = fresh.Lead
	}
}

// leadExplain is the lead agent's plain-words explanation of a request.
func leadExplain(req *Request) string {
	if len(req.Lead) == 0 {
		return ""
	}
	var v lead.Verdict
	if json.Unmarshal(req.Lead, &v) != nil || v.Error != "" {
		return ""
	}
	return v.Explain
}

// precedents are the team's earlier human decisions on similar actions.
func (s *Server) precedents(ctx context.Context, ar approval.Request, before time.Time) []string {
	past, err := s.store.queryRequestsOrdered(ctx, `status IN ('approved','denied') AND via != ?`, `ORDER BY created DESC LIMIT 500`, ViaLead)
	if err != nil {
		return []string{}
	}
	var ds []lead.Decision
	for _, p := range past {
		var pa approval.Request
		if json.Unmarshal(p.Data, &pa) != nil {
			continue
		}
		label := map[bool]string{true: "approved", false: "rejected"}[p.Status == StatusApproved]
		ds = append(ds, lead.Decision{Time: p.Created, Rule: pa.Hit.RuleID, Action: rawAction(pa), Label: label})
	}
	return lead.NewPrecedents(ds).For(rawAction(ar), ar.Hit.RuleID, before, 5)
}

func (s *Server) leadDecide(ctx context.Context, req *Request, approved bool, v lead.Verdict) error {
	d := Decision{RequestID: req.ID, DeviceID: req.DeviceID, Approved: approved, By: LeadAgentName, Via: ViaLead, At: time.Now().UTC().Truncate(time.Second)}
	s.signer.Sign(&d)
	evidence, _ := json.Marshal(map[string]any{"surface": "lead", "model": v.Model, "confidence": v.Confidence, "reason": v.Reason})
	if err := s.store.Decide(ctx, req.ID, approved, LeadAgentName, ViaLead, d.At, evidence, d.Signature); err != nil {
		return err
	}
	s.log.Info("request decided", "id", req.ID, "approved", approved, "by", LeadAgentName, "via", ViaLead)
	s.decided(ctx, req)
	return nil
}

// leadNote is the recommendation shown to approvers when the lead agent deferred.
func leadNote(req *Request) string {
	if len(req.Lead) == 0 {
		return ""
	}
	var v lead.AnswerVerdict
	if json.Unmarshal(req.Lead, &v) != nil || v.Error != "" || v.Reason == "" {
		return ""
	}
	if len(v.Answers) > 0 { // a question it would not answer alone
		return fmt.Sprintf(" Lead agent suggests %s (%.0f%%): %s", answerText(v.Answers), v.Confidence*100, strings.TrimSuffix(v.Reason, "."))
	}
	return fmt.Sprintf(" Lead agent: %s (%.0f%%), %s", v.Decision, v.Confidence*100, strings.TrimSuffix(v.Reason, "."))
}

// --- console ---

func (s *Server) consoleLead(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	now := s.store.now()
	writeJSON(w, map[string]any{"settings": s.store.LeadSettings(r.Context()), "prompt": lead.PromptVersion,
		"week":     s.store.leadStats(r.Context(), now.AddDate(0, 0, -7), now.Add(time.Second)), // through this second
		"canaries": s.store.recentCanaries(r.Context(), 9), "killed": json.RawMessage(nonEmpty(s.store.setting(r.Context(), "lead_killed")))})
}

func nonEmpty(v string) string {
	if v == "" {
		return "null"
	}
	return v
}

func (s *Server) consoleSetLead(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var in LeadSettings
	if decode(r, &in) != nil || in.Threshold < 0.5 || in.Threshold > 1 || !strings.Contains(in.Model, "anthropic.claude") {
		fail(w, http.StatusBadRequest, "choose a Claude model and a confidence threshold between 0.5 and 1")
		return
	}
	if err := s.store.SetLeadSettings(r.Context(), in); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("lead agent settings", "enabled", in.Enabled, "model", in.Model, "threshold", in.Threshold, "task_context", in.TaskContext, "by", admin.Name)
	if in.Enabled {
		_ = s.store.setSetting(r.Context(), "lead_killed", "") // an admin reviewed and turned it back on
		_ = s.store.setSetting(r.Context(), "canary_last", "") // canaries run on the next minute tick
	}
	writeJSON(w, in)
}
