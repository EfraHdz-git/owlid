package daemon

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/ipc"
	"github.com/EfraHdz-git/owlid/internal/policy"
	"github.com/EfraHdz-git/owlid/internal/presence"
)

// idleClock is a settable fake idle time.
type idleClock struct{ ns atomic.Int64 }

func (c *idleClock) set(d time.Duration) { c.ns.Store(int64(d)) }
func (c *idleClock) detector() presence.Detector {
	return presence.Func(func() (time.Duration, error) { return time.Duration(c.ns.Load()), nil })
}

type countingNotifier struct {
	mu   sync.Mutex
	sent []approval.Request
}

func (n *countingNotifier) Notify(_ context.Context, r approval.Request) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = append(n.sent, r)
	return nil
}

func (n *countingNotifier) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.sent)
}

func awayReady(t *testing.T, hold time.Duration) (*Daemon, *idleClock, *countingNotifier) {
	t.Helper()
	d, _ := newDaemon(t)
	n := &countingNotifier{}
	d.EnableApprovals(approval.NewManager(n), "test", hold, "")
	clock := &idleClock{}
	d.SetPresence(clock.detector(), 5*time.Minute)
	return d, clock, n
}

func TestAutoModeFollowsIdleTime(t *testing.T) {
	d, clock, n := awayReady(t, 20*time.Millisecond)
	cwd := t.TempDir()

	clock.set(30 * time.Second) // at the desk
	if dec := d.Decide(context.Background(), shell(cwd, "git push --force")); dec.Outcome != event.OutcomeAsk || n.count() != 0 {
		t.Fatalf("present: %+v, notified %d", dec, n.count())
	}
	clock.set(12 * time.Minute) // stepped away
	dec := d.Decide(context.Background(), shell(cwd, "git push --force"))
	if dec.Outcome != event.OutcomePark || n.count() != 1 {
		t.Fatalf("away: %+v, notified %d", dec, n.count())
	}
	s := d.status()
	if s.Mode != config.ModeAway || s.Setting != config.ModeAuto || s.Presence != event.PresenceAway || s.IdleSeconds != 720 {
		t.Fatalf("status: %+v", s)
	}
}

func TestManualOverridesBeatPresence(t *testing.T) {
	d, clock, n := awayReady(t, 20*time.Millisecond)
	cwd := t.TempDir()
	clock.set(time.Hour)
	d.Handle(context.Background(), ipc.Request{Type: ipc.TypeSetMode, Mode: config.ModeDesk})
	if dec := d.Decide(context.Background(), shell(cwd, "git push --force")); dec.Outcome != event.OutcomeAsk || n.count() != 0 {
		t.Fatalf("forced desk while idle: %+v", dec)
	}
	clock.set(time.Second)
	d.Handle(context.Background(), ipc.Request{Type: ipc.TypeSetMode, Mode: config.ModeAway})
	if dec := d.Decide(context.Background(), shell(cwd, "git push --force")); dec.Outcome != event.OutcomePark || n.count() != 1 {
		t.Fatalf("forced away while present: %+v", dec)
	}
	if r := d.Handle(context.Background(), ipc.Request{Type: ipc.TypeSetMode, Mode: "sometimes"}); r.Error == "" {
		t.Fatal("invalid mode accepted")
	}
}

func TestReturningUserMovesRequestToDesk(t *testing.T) {
	old := backCheckEvery
	backCheckEvery = 10 * time.Millisecond
	t.Cleanup(func() { backCheckEvery = old })

	d, clock, n := awayReady(t, 10*time.Second)
	clock.set(20 * time.Minute)
	go func() {
		for n.count() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		clock.set(2 * time.Second) // keyboard touched while the phone request waits
	}()
	start := time.Now()
	dec := d.Decide(context.Background(), shell(t.TempDir(), "git push --force"))
	if dec.Outcome != event.OutcomeAsk || dec.Reason[:13] != "Welcome back." {
		t.Fatalf("got %+v", dec)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("waited for the full hold instead of noticing the user")
	}
	if open := d.approvals.Open(); len(open) != 0 {
		t.Fatalf("remote request not withdrawn: %+v", open)
	}
}

func TestPresenceRecordedAndUnknownMeansDesk(t *testing.T) {
	d, store := newDaemon(t)
	n := &countingNotifier{}
	d.EnableApprovals(approval.NewManager(n), "test", 20*time.Millisecond, "")
	d.SetPresence(presence.Func(func() (time.Duration, error) { return 0, errors.New("no session") }), time.Minute)
	dec := d.Decide(context.Background(), shell(t.TempDir(), "git push --force"))
	if dec.Outcome != event.OutcomeAsk || n.count() != 0 {
		t.Fatalf("unknown presence must behave as desk: %+v", dec)
	}
	rows, err := store.Rows(context.Background(), 1)
	if err != nil || len(rows) != 1 || !strings.Contains(rows[0].Body, `"presence":"unknown"`) {
		t.Fatalf("presence not recorded: %v %+v", err, rows)
	}
}

// A request that finds the user idle for a minute (not yet away) goes to
// the phone first: a terminal prompt nobody watches would block the agent
// with nothing able to answer it remotely.
func TestInactiveUserGetsPhoneBeforeAway(t *testing.T) {
	d, clock, n := awayReady(t, 20*time.Millisecond)
	cwd := t.TempDir()

	clock.set(2 * time.Minute) // past prompt_idle, short of away_after
	dec := d.Decide(context.Background(), shell(cwd, "git push --force"))
	if dec.Outcome != event.OutcomePark || n.count() != 1 {
		t.Fatalf("inactive: %+v, notified %d", dec, n.count())
	}
	if s := d.status(); s.Presence != event.PresencePresent {
		t.Fatalf("presence should still read present: %+v", s)
	}

	d.SetPromptIdle(5 * time.Minute) // prompt_idle = away_after: the old behavior
	if dec := d.Decide(context.Background(), shell(cwd, "git push --force")); dec.Outcome != event.OutcomeAsk || n.count() != 1 {
		t.Fatalf("old behavior: %+v, notified %d", dec, n.count())
	}
}

func TestInactiveUserReturningGetsTerminalPrompt(t *testing.T) {
	old := backCheckEvery
	backCheckEvery = 10 * time.Millisecond
	t.Cleanup(func() { backCheckEvery = old })

	d, clock, n := awayReady(t, 10*time.Second)
	clock.set(3 * time.Minute)
	go func() {
		for n.count() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		clock.set(time.Second)
	}()
	dec := d.Decide(context.Background(), shell(t.TempDir(), "git push --force"))
	if dec.Outcome != event.OutcomeAsk || !strings.HasPrefix(dec.Reason, "Welcome back.") {
		t.Fatalf("got %+v", dec)
	}
	if open := d.approvals.Open(); len(open) != 0 {
		t.Fatalf("phone request not withdrawn: %+v", open)
	}
}

// A coding agent that hits a rule routed to "@owner" has no owner to ask.
func TestOwnerApproverRefusesCodingAgents(t *testing.T) {
	d, _, _ := awayReady(t, 20*time.Millisecond)
	tc := shell(t.TempDir(), "git push --force")
	v := policy.Verdict{Hit: policy.Hit{Decision: policy.Escalate, RuleID: "x", Approvers: []string{"@owner"}}}
	if why := resolveOwner(tc, &v); !strings.Contains(why, "only a registered autonomous agent") {
		t.Fatalf("coding agent: %q", why)
	}
	tc.Principal = &event.Principal{ID: "bot", Owner: "maria"}
	v.Approvers = []string{"@owner", "@finance", "@owner"}
	if why := resolveOwner(tc, &v); why != "" || strings.Join(v.Approvers, ",") != "@person:maria,@finance" {
		t.Fatalf("agent: %q %v", why, v.Approvers)
	}
	_ = d
}
