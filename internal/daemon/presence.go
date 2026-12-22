package daemon

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/policy"
	"github.com/EfraHdz-git/owlid/internal/presence"
)

// backCheckEvery is how often a remote wait checks whether the user returned.
var backCheckEvery = 2 * time.Second

// SetPresence enables presence detection for auto mode.
func (d *Daemon) SetPresence(p presence.Detector, awayAfter time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.presence = p
	if awayAfter > 0 {
		d.awayAfter = awayAfter
	}
}

// SetPromptIdle sets how recently the user must have touched the keyboard
// or mouse for an escalation to use the agent's own prompt in auto mode.
func (d *Daemon) SetPromptIdle(idle time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if idle > 0 {
		d.promptIdle = idle
	}
}

type effectiveMode struct {
	mode     config.Mode // desk or away: what the pipeline acts on
	presence event.Presence
	idle     time.Duration
	known    bool // idle time could be read
	auto     bool // the setting is auto (presence decides)
	// active: the user touched the machine within prompt_idle, so they will
	// see a prompt in their terminal. In auto mode an escalation that finds
	// the user inactive goes to their phone first, even before away_after:
	// a terminal prompt nobody is watching blocks the agent until someone
	// is back at the keyboard, and nothing can answer it remotely.
	active bool
}

// remoteFirst reports whether an escalation should go to the user's phone
// before the desk: away mode, or auto mode with nobody at the keyboard.
func (e effectiveMode) remoteFirst() bool {
	return e.mode == config.ModeAway || (e.auto && e.known && !e.active)
}

// effective resolves auto mode from idle time. Manual desk/away overrides
// presence; unknown presence counts as desk (the agent's own prompt).
func (d *Daemon) effective() effectiveMode {
	d.mu.Lock()
	setting, det, awayAfter, promptIdle := d.mode, d.presence, d.awayAfter, d.promptIdle
	d.mu.Unlock()

	e := effectiveMode{mode: config.ModeDesk, presence: event.PresenceUnknown, auto: setting == config.ModeAuto}
	if det != nil {
		if idle, err := det.Idle(); err == nil {
			e.idle, e.known = idle, true
			e.active = idle < min(promptIdle, awayAfter)
			e.presence = event.PresencePresent
			if idle >= awayAfter {
				e.presence = event.PresenceAway
			}
		}
	}
	switch setting {
	case config.ModeAway:
		e.mode = config.ModeAway
	case config.ModeAuto:
		if e.presence == event.PresenceAway {
			e.mode = config.ModeAway
		}
	}
	return e
}

// agentHold is how long an autonomous agent's escalation waits before it is
// parked. Short: the agent API answers "pending" and the agent polls, so no
// HTTP request hangs for minutes. Approvers are notified either way.
var agentHold = 2 * time.Second

// holdFor is how long an escalation waits for a remote answer.
func (d *Daemon) holdFor(tc *event.ToolCall) time.Duration {
	if tc.Principal != nil {
		return min(agentHold, d.hold)
	}
	return d.hold
}

// escalateRemote sends the request to a remote human and waits. If the
// user touches the machine again (auto mode) before anyone answers, the
// remote request is withdrawn and back is true: the decision moves to the
// desk instead of making the user answer on their phone while sitting here.
func (d *Daemon) escalateRemote(ctx context.Context, tc *event.ToolCall, h policy.Hit) (approval.Request, approval.Outcome, bool, error) {
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var back atomic.Bool
	if d.currentMode() == config.ModeAuto && tc.Principal == nil { // nobody returns to an autonomous agent's desk
		every := backCheckEvery // read here: the goroutine may outlive this call
		go func() {
			ticker := time.NewTicker(every)
			defer ticker.Stop()
			for {
				select {
				case <-waitCtx.Done():
					return
				case <-ticker.C:
					if d.effective().active {
						back.Store(true)
						cancel()
						return
					}
				}
			}
		}()
	}
	req, out, err := d.approvals.Escalate(waitCtx, tc, h, d.holdFor(tc))
	if err == nil && out.Parked && back.Load() && ctx.Err() == nil {
		d.approvals.Withdraw(req.ID)
		return req, out, true, nil
	}
	return req, out, false, err
}
