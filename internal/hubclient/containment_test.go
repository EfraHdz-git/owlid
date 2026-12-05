package hubclient

import (
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/daemon"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/ipc"
)

// waitOutcome retries a call until its decision matches (kill switches
// arrive with the next long poll, within seconds).
func waitOutcome(t *testing.T, r *leadRig, cmd string, stopped bool) event.Decision {
	t.Helper()
	var dec event.Decision
	for range 400 { // up to 20 s: the race detector slows CI runners
		dec = r.call(cmd, "")
		if (dec.RuleID == daemon.RuleStopped) == stopped {
			return dec
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s: stopped=%v never reached: %+v", cmd, stopped, dec)
	return dec
}

// The circuit breaker pauses a session that keeps hitting the rules; the
// developer resumes it.
func TestCircuitBreaker(t *testing.T) {
	r := newLeadRig(t)
	if dec := r.call("ls", ""); dec.Outcome != event.OutcomeAllow {
		t.Fatalf("ls: %+v", dec)
	}
	for i := range 5 {
		if dec := r.call("cat .env"+strings.Repeat(" ", i), ""); dec.Outcome != event.OutcomeDeny {
			t.Fatalf("blocked read %d: %+v", i, dec)
		}
	}
	dec := r.call("ls", "")
	if dec.Outcome != event.OutcomeDeny || dec.RuleID != daemon.RuleStopped || !strings.Contains(dec.Reason, "paused this session") {
		t.Fatalf("paused session: %+v", dec)
	}
	r.d.Handle(r.ctx, ipc.Request{Type: ipc.TypeResume})
	if dec := r.call("ls", ""); dec.Outcome != event.OutcomeAllow {
		t.Fatalf("resumed: %+v", dec)
	}
}

// An admin stops one machine, then every machine; resuming returns to
// normal policy.
func TestKillSwitches(t *testing.T) {
	r := newLeadRig(t)
	dev := r.c.link.DeviceID
	r.admin.Post("/api/console/devices/"+dev+"/stop", map[string]any{}, 400) // a reason is required
	r.admin.Post("/api/console/devices/"+dev+"/stop", map[string]any{"reason": "suspected compromise"}, 200)
	dec := waitOutcome(t, r, "ls", true)
	if !strings.Contains(dec.Reason, "suspected compromise") || !strings.Contains(dec.Reason, "ad") {
		t.Fatalf("stop reason: %+v", dec)
	}
	r.jo.Post("/api/console/devices/"+dev+"/resume", map[string]any{}, 403) // only admins and security
	r.admin.Post("/api/console/devices/"+dev+"/resume", map[string]any{}, 200)
	waitOutcome(t, r, "ls", false)

	r.admin.Post("/api/console/stop-all", map[string]any{"reason": "incident 42"}, 200)
	if dec := waitOutcome(t, r, "ls", true); !strings.Contains(dec.Reason, "every agent in the company") {
		t.Fatalf("stop all: %+v", dec)
	}
	if s := r.admin.Get("/api/console/containment", 200); !strings.Contains(s, "incident 42") {
		t.Fatalf("containment: %s", s)
	}
	r.admin.Post("/api/console/resume-all", map[string]any{}, 200)
	waitOutcome(t, r, "ls", false)
}
