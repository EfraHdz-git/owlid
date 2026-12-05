package daemon

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/monitor"
)

// Containment (phase 7) on the device: kill switches from the hub (this
// machine, or every machine) and a circuit breaker per agent session. While
// either applies, every agent action is denied and recorded; nothing here
// can allow anything that policy would not.

// Circuit breaker: this many blocked actions in one session within the
// window pause the session.
const (
	breakerAfter  = 5
	breakerWindow = 10 * time.Minute
)

// RuleStopped marks actions denied by a kill switch or a paused session.
const RuleStopped = "owlid.stopped"

type containment struct {
	mu       sync.Mutex
	stopAll  *hub.Stop
	device   *hub.Stop
	epoch    int64
	paused   map[string]string      // session -> why
	blocked  map[string][]time.Time // session -> recent blocked actions
	notified string                 // the stop the developer was last told about
}

func newContainment() *containment {
	return &containment{paused: map[string]string{}, blocked: map[string][]time.Time{}}
}

// ApplyControls takes the hub's kill switches (every long poll).
func (d *Daemon) ApplyControls(c hub.Controls) {
	k := d.contain
	k.mu.Lock()
	k.stopAll, k.device = c.StopAll, c.Device
	cleared := 0
	if c.Epoch > k.epoch {
		if k.epoch != 0 || len(k.paused) > 0 { // a resume happened: lift the breaker's pauses too
			cleared = len(k.paused)
			k.paused, k.blocked = map[string]string{}, map[string][]time.Time{}
		}
		k.epoch = c.Epoch
	}
	stop := c.Device
	if stop == nil {
		stop = c.StopAll
	}
	key := ""
	if stop != nil {
		key = stop.By + stop.At.String()
	}
	tell := key != "" && key != k.notified
	k.notified = key
	k.mu.Unlock()
	if cleared > 0 {
		d.log.Info("paused sessions resumed by the hub", "sessions", cleared)
	}
	if tell {
		d.log.Warn("agents stopped by the hub", "by", stop.By, "reason", stop.Reason)
		d.toast("Owlid stopped your agents", fmt.Sprintf("%s stopped agents on this machine: %s. Every agent action is denied until it is resumed.", stop.By, stop.Reason), "")
	}
}

// stopped returns why tc must be denied regardless of policy, or "".
func (k *containment) stopped(tc *event.ToolCall) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.stopAll != nil:
		return fmt.Sprintf("An admin (%s) stopped every agent in the company: %s.", k.stopAll.By, k.stopAll.Reason)
	case k.device != nil:
		return fmt.Sprintf("An admin (%s) stopped agents on this machine: %s.", k.device.By, k.device.Reason)
	case k.paused[tc.SessionID] != "":
		return k.paused[tc.SessionID]
	}
	return ""
}

// observe counts blocked actions per session; it reports a session it
// just paused.
func (k *containment) observe(tc *event.ToolCall, dec event.Decision) bool {
	if dec.Outcome != event.OutcomeDeny || dec.RuleID == RuleStopped || tc.SessionID == "" {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	recent := k.blocked[tc.SessionID][:0]
	for _, t := range k.blocked[tc.SessionID] {
		if tc.Time.Sub(t) <= breakerWindow {
			recent = append(recent, t)
		}
	}
	recent = append(recent, tc.Time)
	k.blocked[tc.SessionID] = recent
	if len(recent) < breakerAfter || k.paused[tc.SessionID] != "" {
		return false
	}
	k.paused[tc.SessionID] = fmt.Sprintf("Owlid paused this session after %d blocked actions in %s.", len(recent), breakerWindow)
	return true
}

// resume lifts the circuit breaker's pauses ("" for every session) and
// reports how many were lifted. Kill switches from the hub stay: only an
// admin lifts those.
func (k *containment) resume(session string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	if session == "" {
		n := len(k.paused)
		k.paused, k.blocked = map[string]string{}, map[string][]time.Time{}
		return n
	}
	if _, ok := k.paused[session]; !ok {
		return 0
	}
	delete(k.paused, session)
	delete(k.blocked, session)
	return 1
}

// pausedSessions lists the sessions the breaker paused (for status).
func (k *containment) pausedSessions() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]string, 0, len(k.paused))
	for s := range k.paused {
		out = append(out, s)
	}
	return out
}

// containDecision denies tc when a kill switch or a pause applies.
func (d *Daemon) containDecision(tc *event.ToolCall) (event.Decision, bool) {
	why := d.contain.stopped(tc)
	if why == "" {
		return event.Decision{}, false
	}
	return event.Decision{ToolCallID: tc.ID, Outcome: event.OutcomeDeny, RuleID: RuleStopped, Tier: event.TierCritical, DecidedBy: event.DecidedByRules,
		Reason: "Owlid: " + why + " Stop now and tell the user; do not retry."}, true
}

// breaker runs after each decision: a session that keeps hitting the rules
// is paused, and the security group hears about it.
func (d *Daemon) breaker(tc *event.ToolCall, dec event.Decision) {
	if !d.contain.observe(tc, dec) {
		return
	}
	d.log.Warn("session paused by the circuit breaker", "session", tc.SessionID, "agent", tc.Agent)
	d.toast("Owlid paused an agent session", fmt.Sprintf("A %s session hit the rules %d times in %s, so Owlid paused it. Run `owlid resume` to continue.", tc.Agent, breakerAfter, breakerWindow), "")
	d.reportSignals([]monitor.Finding{{ID: tc.ID + "-paused", Kind: monitor.KindSessionPaused, Severity: monitor.SeverityHigh,
		Summary: fmt.Sprintf("Owlid paused an agent session after %d blocked actions in %s.", breakerAfter, breakerWindow),
		Agent:   string(tc.Agent), SessionID: tc.SessionID, Project: tc.Cwd, Time: tc.Time}}, nil)
}

// RosterChanged tells the developer that a newer team roster was pinned: it
// decides who may approve high-risk actions on this machine, so it is never
// silent. A change nobody expected (a new admin) is worth reporting.
func (d *Daemon) RosterChanged(version int, admins []string) {
	d.log.Warn("team roster changed", "version", version, "admins", admins)
	d.toast("Owlid: your team roster changed", fmt.Sprintf("Version %d is now trusted on this machine. Admins: %s. If you did not expect a change, tell your security team.",
		version, strings.Join(admins, ", ")), "")
}
