// Package daemon is Owlid's per-user decision service.
//
// Pipeline per tool call: one-time grants, then rules, then (for
// escalations) either the agent's native prompt (desk mode) or a remote
// human with parking (away mode). Every decision is audited.
package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"strings"
	"sync"
	"time"

	"github.com/EfraHdz-git/owlid/internal/agents"
	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/attention"
	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/bundles"
	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/ipc"
	"github.com/EfraHdz-git/owlid/internal/monitor"
	"github.com/EfraHdz-git/owlid/internal/policy"
	"github.com/EfraHdz-git/owlid/internal/presence"
	"github.com/EfraHdz-git/owlid/internal/tokens"
	"github.com/EfraHdz-git/owlid/internal/version"
)

// Daemon decides tool calls and records every decision.
type Daemon struct {
	audit    *audit.Store
	tokens   *tokens.Store
	policies *policyCache
	log      *slog.Logger
	now      func() time.Time
	machine  string
	user     string

	// approvals always exists: agents without a native prompt park requests
	// locally. remote is set when a notifier can reach a human elsewhere.
	approvals    *approval.Manager
	remote       bool
	notifierName string
	hold         time.Duration
	stateDir     string
	mu           sync.Mutex
	mode         config.Mode // auto, or a manual desk/away override

	// Presence: idle time from the OS; nil means unknown (treated as desk).
	presence   presence.Detector
	awayAfter  time.Duration
	promptIdle time.Duration
	agents     *agents.Registry // autonomous agents (agent API), nil when off

	uiURL string // the local web UI, with its session token (see api.go)

	attention *attention.Router
	monitor   *monitor.Monitor
	contain   *containment

	// hub, when this device is enrolled, receives escalations routed to
	// approver groups and learns about requests answered locally.
	hub Hub

	company *gateway.Company // company MCP servers (see company.go)
	context bundles.Context  // latest company rules and skills (see context.go)
}

// Hub is the daemon's view of an Owlid hub (see internal/hubclient).
type Hub interface {
	approval.Notifier
	Close(ctx context.Context, id string) error
	User() string
	URL() string
	// VerifyPasskey checks an approval against the approver's passkey and
	// the pinned team roster, without trusting the hub.
	VerifyPasskey(dec hub.Decision, req approval.Request) error
	// RosterVersion is the pinned team roster version (0: none yet).
	RosterVersion() int
}

// SetHub enrolls the daemon with a hub.
func (d *Daemon) SetHub(h Hub) {
	d.hub = h
	if l, ok := h.(leaser); ok {
		d.Company().Lease = l.Lease // company credentials are borrowed from this hub
	}
}

// New returns a daemon that records to store, in desk mode, with no notifier.
func New(store *audit.Store, log *slog.Logger) *Daemon {
	host, _ := os.Hostname()
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	return &Daemon{
		audit:      store,
		policies:   &policyCache{entries: map[string]*cached{}, log: log},
		log:        log,
		now:        time.Now,
		machine:    host,
		user:       name,
		hold:       config.DefaultHold,
		mode:       config.ModeAuto,
		awayAfter:  config.DefaultAwayAfter,
		promptIdle: config.DefaultPromptIdle,
		approvals:  approval.NewManager(nil),
		attention:  attention.New(),
		monitor:    monitor.New(),
		contain:    newContainment(),
	}
}

// SetAgents gives the daemon the registry of autonomous agents it serves
// (the agent API); a hub link reports it and applies suspensions.
func (d *Daemon) SetAgents(r *agents.Registry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.agents = r
}

// Agents is the registry of autonomous agents, or nil when the agent API
// is off.
func (d *Daemon) Agents() *agents.Registry {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.agents
}

// RequestState reports where an escalation stands, for callers that poll
// (the agent API).
func (d *Daemon) RequestState(id string) (approval.State, approval.Resolution) {
	return d.approvals.Lookup(id)
}

// Machine is the host name recorded on tool calls.
func (d *Daemon) Machine() string { return d.machine }

// EnableApprovals turns on remote approvals through m. stateDir (may be
// empty) is where the desk/away mode is persisted.
func (d *Daemon) EnableApprovals(m *approval.Manager, notifierName string, hold time.Duration, stateDir string) {
	d.approvals, d.notifierName, d.hold, d.stateDir, d.remote = m, notifierName, hold, stateDir, true
	if stateDir != "" {
		d.mode = config.LoadState(stateDir).Mode
	}
}

func (d *Daemon) currentMode() config.Mode {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.mode
}

// Handle answers one IPC request.
func (d *Daemon) Handle(ctx context.Context, req ipc.Request) ipc.Response {
	switch req.Type {
	case ipc.TypePing:
		return ipc.Response{Version: version.Get().Version}
	case ipc.TypeDecide:
		if req.ToolCall == nil {
			return ipc.Response{Error: "decide needs a tool_call"}
		}
		// Who is asking is this daemon's user on this machine, whatever the
		// caller claims: a script must not file requests as someone else.
		req.ToolCall.User, req.ToolCall.MachineID = d.user, d.machine
		dec := d.Decide(ctx, req.ToolCall)
		return ipc.Response{Decision: &dec}
	case ipc.TypeStatus:
		return ipc.Response{Status: d.status()}
	case ipc.TypeSetMode:
		return d.setMode(req.Mode)
	case ipc.TypeApprovals:
		return ipc.Response{Approvals: d.approvals.Open()}
	case ipc.TypeUI:
		if u := d.uiAddress(); u != "" {
			return ipc.Response{URL: u}
		}
		return ipc.Response{Error: "the local UI is not running"}
	case ipc.TypeCatalog:
		return d.companyCatalog()
	case ipc.TypeCallTool:
		return d.callCompanyTool(ctx, req)
	case ipc.TypeContext:
		return d.companyContext()
	case ipc.TypeSignals:
		d.reportSignals(req.Findings, nil)
		return ipc.Response{}
	case ipc.TypeTrusted:
		d.Company().Retry(ctx)
		return d.companyCatalog()
	case ipc.TypeResume:
		n := d.contain.resume(req.ID)
		d.log.Info("paused sessions resumed by the developer", "sessions", n)
		return ipc.Response{Status: d.status()}
	case ipc.TypeResolve:
		by := "local:" + d.user
		if err := d.Resolve(req.ID, req.Approve, by, event.SurfaceLocalUI); err != nil {
			return ipc.Response{Error: err.Error()}
		}
		return ipc.Response{Status: d.status()}
	default:
		return ipc.Response{Error: fmt.Sprintf("unknown request type %q", req.Type)}
	}
}

func (d *Daemon) status() *ipc.Status {
	eff := d.effective()
	s := &ipc.Status{Paused: d.contain.pausedSessions(), Version: version.Get().Version, Mode: eff.mode, Setting: d.currentMode(),
		Presence: eff.presence, Notifier: d.notifierName, AwayAfterSeconds: int(d.awayAfter.Seconds())}
	if eff.known {
		s.IdleSeconds = int(eff.idle.Seconds())
	}
	if d.hub != nil {
		s.Hub, s.HubURL, s.Roster = d.hub.User()+" at "+d.hub.URL(), d.hub.URL(), d.hub.RosterVersion()
		if t, ok := d.hub.(interface{ SharesTask() bool }); ok {
			s.SharesTask = t.SharesTask()
		}
		s.Stopped = d.contain.stopped(&event.ToolCall{})
	}
	open := d.approvals.Open()
	s.Open = len(open)
	s.Attention = d.attention.Signals(open)
	return s
}

func (d *Daemon) setMode(m config.Mode) ipc.Response {
	if !m.Valid() {
		return ipc.Response{Error: "mode must be auto, desk or away"}
	}
	if m == config.ModeAway && !d.remote {
		return ipc.Response{Error: "away mode needs a notifier: run `owlid notify setup`, then restart the daemon"}
	}
	d.mu.Lock()
	d.mode = m
	d.mu.Unlock()
	if d.stateDir != "" {
		if err := config.SaveState(d.stateDir, config.State{Mode: m}); err != nil {
			d.log.Error("save state", "err", err)
		}
	}
	d.log.Info("mode changed", "mode", m)
	return ipc.Response{Status: d.status()}
}

// Resolve applies a human decision to a waiting or parked request.
//
// Local surfaces (the CLI over the control socket, the local web page) can
// be driven by any program running as this user, an agent's script
// included. So they may not approve what needs a person's passkey: critical
// requests, and on a hub-linked machine high-risk requests or requests
// routed to other approvers. Denying is always allowed.
func (d *Daemon) Resolve(id string, approved bool, by string, surface event.Surface) error {
	if approved {
		for _, r := range d.approvals.Open() {
			if r.ID != id {
				continue
			}
			tier := r.Hit.Tier
			if tier == event.TierCritical || (d.hub != nil && (tier == event.TierHigh || len(r.Hit.Approvers) > 0)) {
				return fmt.Errorf("this %s-risk request needs a passkey: approve it in the Owlid hub, not on this machine", tier)
			}
		}
	}
	return d.resolve(id, approval.Resolution{Approved: approved, By: by, Surface: surface})
}

func (d *Daemon) resolve(id string, res approval.Resolution) error {
	approved, by, surface := res.Approved, res.By, res.Surface
	err := d.approvals.Resolve(id, res)
	if err == nil {
		d.log.Info("approval resolved", "id", id, "approved", approved, "by", by)
		if d.hub != nil && surface != event.SurfacePasskey && surface != event.SurfaceWhatsApp && surface != event.SurfaceMCPCode && surface != event.SurfaceMCPApp && !strings.HasPrefix(by, "hub:") {
			go func() { _ = d.hub.Close(context.Background(), id) }() // answered here: withdraw it from the hub
		}
	}
	return err
}

// Refuse records a deny the caller decided itself (an autonomous agent
// calling a company tool it was not granted) in the audit, like any other
// decision, so the attempt is visible.
func (d *Daemon) Refuse(ctx context.Context, tc *event.ToolCall, ruleID, reason string) event.Decision {
	if tc.MachineID == "" {
		tc.MachineID = d.machine
	}
	tc.Presence = d.effective().presence
	dec := event.Decision{ToolCallID: tc.ID, Outcome: event.OutcomeDeny, Reason: reason, RuleID: ruleID,
		Tier: event.TierHigh, DecidedBy: event.DecidedByRules}
	if _, err := d.audit.Append(ctx, audit.Entry{Time: d.now(), ToolCall: *tc, Decision: dec}); err != nil {
		d.log.Error("audit append failed", "err", err, "tool_call", tc.ID)
	}
	d.securitySignals(tc, dec)
	return dec
}

// Decide runs the decision pipeline for one tool call.
func (d *Daemon) Decide(ctx context.Context, tc *event.ToolCall) event.Decision {
	start := d.now()
	if tc.MachineID == "" {
		tc.MachineID = d.machine
	}
	if tc.User == "" {
		tc.User = d.user
	}
	tc.Presence = d.effective().presence // recorded in the audit for every call
	dec := d.decide(ctx, tc)
	dec.LatencyMS = d.now().Sub(start).Milliseconds()
	if _, err := d.audit.Append(ctx, audit.Entry{Time: start, ToolCall: *tc, Decision: dec}); err != nil {
		// Never block the agent on bookkeeping, but make the gap visible.
		d.log.Error("audit append failed", "err", err, "tool_call", tc.ID)
	}
	d.securitySignals(tc, dec)
	d.breaker(tc, dec)
	for _, s := range d.attention.Observe(tc, dec) {
		d.log.Info("attention", "kind", s.Kind, "summary", s.Summary)
	}
	return dec
}

func (d *Daemon) decide(ctx context.Context, tc *event.ToolCall) event.Decision {
	if dec, stop := d.containDecision(tc); stop { // a kill switch or a paused session: deny, before anything else
		return dec
	}
	v := policy.NewEvaluator(d.policies.get(tc.Cwd)).Evaluate(tc)
	refuse := resolveOwner(tc, &v)
	dec := toDecision(tc.ID, v)
	if refuse != "" && v.Decision == policy.Escalate {
		dec.Outcome, dec.Surface, dec.Reason = event.OutcomeDeny, "", refuse
		return dec
	}
	if v.Decision != policy.Escalate {
		return dec // grants only answer escalations: a deny always wins
	}
	// A grant answers the retry of a parked request that was approved
	// later, whether it was routed to approvers or asked of the user.
	if by, answers, ok := d.approvals.TakeGrantAnswers(tc); ok {
		dec.Outcome, dec.DecidedBy, dec.Surface, dec.Answers = event.OutcomeAllow, event.DecidedByGrant, "", answers
		dec.Reason = "Owlid: approved earlier by " + by + " (one-time grant)"
		if len(answers) > 0 {
			dec.Reason = "Owlid: answered earlier by " + by
		}
		return dec
	}
	if len(v.Approvers) > 0 {
		if d.hub != nil {
			return d.routeToHub(ctx, tc, v.Hit, dec)
		}
		return needsApprover(dec, v.Hit)
	}
	// An autonomous agent has nobody at its keyboard: its escalations always
	// go to remote approvers when there are any, whatever this machine's
	// presence says.
	if !d.remote || (tc.Principal == nil && !d.effective().remoteFirst()) {
		return d.atDesk(ctx, dec, tc, v.Hit)
	}

	req, out, back, err := d.escalateRemote(ctx, tc, v.Hit)
	switch {
	case back:
		d.log.Info("user is back; request moved from remote to desk", "id", req.ID)
		dec = d.atDesk(ctx, dec, tc, v.Hit)
		dec.Reason = "Welcome back. " + dec.Reason
		return dec
	case err != nil:
		d.log.Error("notify failed; falling back to the native prompt", "err", err)
		return dec
	case out.Parked && tc.Principal != nil:
		dec.Outcome = event.OutcomePark
		dec.Reason = agentParked(req, v.Hit)
	case out.Parked:
		dec.Outcome = event.OutcomePark
		dec.Reason = fmt.Sprintf("Owlid parked this as request %s: %s. The user is not at the keyboard and has been notified. "+
			"Do not retry now; end your turn. Once they approve, the same action will be allowed once.", req.ID, message(v.Hit))
	case out.Approved:
		dec = approved(dec, out.Resolution)
	default:
		dec.Outcome = event.OutcomeDeny
		dec.DecidedBy = decidedBy(out.By)
		dec.Surface = out.Surface
		dec.Reason = "Owlid: denied by " + out.By
	}
	return dec
}

// approved fills an approval from a remote resolution; a question's
// answers go back to the agent.
func approved(dec event.Decision, res approval.Resolution) event.Decision {
	dec.Outcome = event.OutcomeAllow
	dec.DecidedBy = decidedBy(res.By)
	dec.Surface = res.Surface
	dec.Reason = "Owlid: approved by " + res.By
	if len(res.Answers) > 0 {
		dec.Answers = res.Answers
		dec.Reason = "Owlid: answered by " + res.By
	}
	return dec
}

// atDesk answers an escalation while the user is at the machine: the agent's
// native prompt, or a local park for agents that have none.
func (d *Daemon) atDesk(ctx context.Context, dec event.Decision, tc *event.ToolCall, h policy.Hit) event.Decision {
	if tc.NativePrompt() {
		return dec
	}
	if d.hub != nil && needsPasskey(h.Tier) {
		// Parked here it could never be approved: this machine refuses what
		// needs a passkey (Resolve), and the hub would not know about it.
		return d.parkOnHub(ctx, dec, tc, h)
	}
	return parkLocally(dec, d.approvals.Park(tc, h), h)
}

// needsPasskey reports whether, on a machine linked to a hub, only a
// person's passkey on the hub may approve a request of this tier (the same
// line Resolve draws for local surfaces).
func needsPasskey(t event.Tier) bool { return t == event.TierHigh || t == event.TierCritical }

// parkOnHub sends an escalation the developer must approve with their
// passkey to the hub, as their own request, and parks it: the agent is told
// where it waits and retries once it is approved.
func (d *Daemon) parkOnHub(ctx context.Context, dec event.Decision, tc *event.ToolCall, h policy.Hit) event.Decision {
	dec.Surface = ""
	req, out, err := d.approvals.EscalateVia(ctx, tc, h, min(agentHold, d.hold), d.hub)
	switch {
	case err != nil:
		d.log.Error("hub unreachable; request parked on this machine", "id", req.ID, "err", err)
		return parkLocally(dec, d.approvals.Park(tc, h), h)
	case out.Parked:
		if p, ok := d.hub.(interface {
			Park(context.Context, string) error
		}); ok {
			go func() { _ = p.Park(context.WithoutCancel(ctx), req.ID) }()
		}
		dec.Outcome = event.OutcomePark
		dec.Reason = fmt.Sprintf("Owlid: %s (%s, tier %s). It needs the user's passkey and is waiting on the Owlid hub as request %s (%s/r/%s). "+
			"Stop and tell the user; once they approve it, retry exactly the same action once.", message(h), ruleName(h), h.Tier, req.ID, d.hub.URL(), req.ID)
		return dec
	case out.Approved:
		return approved(dec, out.Resolution)
	}
	dec.Outcome, dec.DecidedBy, dec.Surface = event.OutcomeDeny, decidedBy(out.By), out.Surface
	dec.Reason = "Owlid: denied by " + out.By
	return dec
}

// toDecision maps a policy verdict to what the agent is told when no remote
// human is involved: escalations go to the agent's native prompt.
func toDecision(id string, v policy.Verdict) event.Decision {
	dec := event.Decision{ToolCallID: id, RuleID: v.RuleID, Tier: v.Tier, DecidedBy: event.DecidedByRules}
	switch v.Decision {
	case policy.Allow:
		dec.Outcome = event.OutcomeAllow
		dec.Reason = "Owlid: allowed by " + ruleName(v.Hit)
	case policy.Escalate:
		dec.Outcome = event.OutcomeAsk
		dec.Surface = event.SurfaceNative
		dec.Reason = fmt.Sprintf("Owlid: %s (%s, tier %s)", message(v.Hit), ruleName(v.Hit), v.Tier)
	default:
		dec.Outcome = event.OutcomeDeny
		dec.Reason = fmt.Sprintf("Owlid blocked this: %s (%s)", message(v.Hit), ruleName(v.Hit))
	}
	return dec
}

// parkLocally answers an escalation for an agent that cannot ask its user
// (sending it "ask" would let the call through): the request waits for the
// user to run `owlid approve`, then the agent retries once.
func parkLocally(dec event.Decision, req approval.Request, h policy.Hit) event.Decision {
	dec.Outcome = event.OutcomePark
	dec.Surface = ""
	if req.ToolCall.Principal != nil {
		dec.Reason = agentParked(req, h)
		return dec
	}
	dec.Reason = fmt.Sprintf("Owlid: %s (%s, tier %s). This needs the user's approval. Stop and tell the user to run "+
		"`owlid approve %s` (or `owlid deny %s`); after they approve, retry exactly the same action once.",
		message(h), ruleName(h), h.Tier, req.ID, req.ID)
	return dec
}

// agentParked tells an autonomous agent that a person must decide; the
// agent API adds how to wait for the answer.
func agentParked(req approval.Request, h policy.Hit) string {
	return fmt.Sprintf("Owlid: %s (%s, tier %s). It waits for a person's approval as request %s.",
		message(h), ruleName(h), h.Tier, req.ID)
}

// needsApprover handles escalations routed to a group. The agent's native
// prompt would let the requester approve their own request, so it is never
// used; until the hub delivers requests to approvers, the call is denied
// with an explanation.
func needsApprover(dec event.Decision, h policy.Hit) event.Decision {
	dec.Outcome = event.OutcomeDeny
	dec.Surface = ""
	dec.Approvers = h.Approvers
	dec.Reason = fmt.Sprintf("Owlid: %s This needs approval from %s, and a requester cannot approve their own request "+
		"(%s, tier %s). Ask an approver, or use a different profile.", message(h), strings.Join(h.Approvers, " or "), ruleName(h), h.Tier)
	return dec
}

func ruleName(h policy.Hit) string {
	if h.RuleID == "" {
		return "policy default"
	}
	return "rule " + h.RuleID
}

func message(h policy.Hit) string {
	if h.Message == "" {
		return "needs a human decision"
	}
	return h.Message
}
