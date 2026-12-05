package hubclient

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/daemon"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
	"github.com/EfraHdz-git/owlid/internal/paths"
	"github.com/EfraHdz-git/owlid/internal/trust"
)

// TestJuniorForcePushApprovedByStaff is the phase 3 exit demo, in process:
// a junior's agent wants to force-push, the junior profile routes it to
// @staff, the request reaches the hub, a staff engineer approves with a
// passkey, the signed decision comes back, and the agent's call is allowed
// with the approver recorded.
func TestJuniorForcePushApprovedByStaff(t *testing.T) {
	home := t.TempDir()
	t.Setenv(paths.EnvHome, home)
	if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte("profile: junior\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := hubtest.NewEnv(t)
	junior := e.Person("jules", "junior")
	staff := e.Person("sam", "staff")
	e.Person("ada", "admin").SignRoster(200) // high-risk approvals need a signed team roster
	dev := e.Enroll(junior)

	c, err := New(&Link{URL: e.Srv.URL, DeviceID: dev.ID, Token: dev.Token, User: dev.User, HubKey: e.KeyB64})
	if err != nil {
		t.Fatal(err)
	}
	tr := e.Srv.Client().Transport
	c.http, c.poll = &http.Client{Transport: tr, Timeout: 15 * time.Second}, &http.Client{Transport: tr, Timeout: 70 * time.Second}
	ts, err := trust.Open(home, e.Public) // passkeys are bound to the public origin
	if err != nil {
		t.Fatal(err)
	}
	_ = ts.OpenFirstUse() // owlid login
	c.UseTrust(ts)
	if v, err := c.RefreshRoster(context.Background()); err != nil || v != 1 {
		t.Fatalf("pin roster: v%d %v", v, err)
	}

	key, _ := audit.LoadOrCreateKey(filepath.Join(home, "device.key"))
	store, err := audit.Open(filepath.Join(home, "audit.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	d := daemon.New(store, log)
	d.SetHub(c)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go c.Run(ctx, log, d.ResolveFromHub)

	push := func() *event.ToolCall {
		now := time.Now()
		return &event.ToolCall{ID: event.NewID(now), Time: now, Agent: event.AgentClaudeCode, SessionID: "s1", Cwd: t.TempDir(),
			Tool: "Bash", Kind: event.KindShell, Normalized: event.Normalized{Command: "git push --force origin main"}}
	}
	decide := func(tc *event.ToolCall) chan event.Decision {
		out := make(chan event.Decision, 1)
		go func() { out <- d.Decide(ctx, tc) }()
		return out
	}

	tc := push()
	got := decide(tc)
	staff.WaitForOpen(tc.ID)
	junior.Decide(tc.ID, "approve", http.StatusForbidden) // the requester cannot approve their own request
	staff.Decide(tc.ID, "approve", 200)
	select {
	case dec := <-got:
		if dec.Outcome != event.OutcomeAllow || !strings.Contains(string(dec.DecidedBy), "sam") || dec.Surface != event.SurfacePasskey {
			t.Fatalf("approved decision: %+v", dec)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the agent's call was not released by the staff approval")
	}

	tc = push()
	got = decide(tc)
	staff.WaitForOpen(tc.ID)
	staff.Decide(tc.ID, "deny", 200)
	if dec := <-got; dec.Outcome != event.OutcomeDeny || !strings.Contains(dec.Reason, "sam") {
		t.Fatalf("denied decision: %+v", dec)
	}

	// The audit log records who approved.
	if n, err := store.Verify(ctx); err != nil || n < 2 {
		t.Fatalf("audit: %d %v", n, err)
	}
}

// A decision signed by a different key is ignored.
func TestForgedDecisionIgnored(t *testing.T) {
	e := hubtest.NewEnv(t)
	owner := e.Person("fay", "staff")
	dev := e.Enroll(owner)
	other := hubtest.NewEnv(t) // a different hub key
	c, err := New(&Link{URL: e.Srv.URL, DeviceID: dev.ID, Token: dev.Token, User: dev.User, HubKey: other.KeyB64})
	if err != nil {
		t.Fatal(err)
	}
	tr := e.Srv.Client().Transport
	c.http, c.poll = &http.Client{Transport: tr}, &http.Client{Transport: tr}
	dev.Escalate("x-1")
	owner.Decide("x-1", "approve", 200)
	applied := make(chan string, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go c.Run(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), func(d hub.Decision) error { applied <- d.RequestID; return nil })
	select {
	case id := <-applied:
		t.Fatalf("a decision with a signature from another key was applied: %s", id)
	case <-ctx.Done():
	}
}

// Without a pinned, admin-signed roster, a hub approval of a high-risk
// action is refused: the hub's signature alone is not enough.
func TestHighRiskApprovalNeedsPinnedRoster(t *testing.T) {
	home := t.TempDir()
	t.Setenv(paths.EnvHome, home)
	if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte("profile: junior\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := hubtest.NewEnv(t)
	junior := e.Person("jules", "junior")
	staff := e.Person("sam", "staff")
	dev := e.Enroll(junior) // no roster signed
	c, err := New(&Link{URL: e.Srv.URL, DeviceID: dev.ID, Token: dev.Token, User: dev.User, HubKey: e.KeyB64})
	if err != nil {
		t.Fatal(err)
	}
	tr := e.Srv.Client().Transport
	c.http, c.poll = &http.Client{Transport: tr}, &http.Client{Transport: tr, Timeout: 70 * time.Second}
	ts, _ := trust.Open(home, e.Public)
	_ = ts.OpenFirstUse() // owlid login
	c.UseTrust(ts)
	key, _ := audit.LoadOrCreateKey(filepath.Join(home, "device.key"))
	store, err := audit.Open(filepath.Join(home, "audit.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	d := daemon.New(store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.SetHub(c)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go c.Run(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), d.ResolveFromHub)

	now := time.Now()
	tc := &event.ToolCall{ID: event.NewID(now), Time: now, Agent: event.AgentClaudeCode, SessionID: "s1", Cwd: t.TempDir(),
		Tool: "Bash", Kind: event.KindShell, Normalized: event.Normalized{Command: "git push --force origin main"}}
	decideCtx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	got := make(chan event.Decision, 1)
	go func() { got <- d.Decide(decideCtx, tc) }()
	staff.WaitForOpen(tc.ID)
	staff.Decide(tc.ID, "approve", 200)
	if dec := <-got; dec.Outcome == event.OutcomeAllow {
		t.Fatal("a high-risk approval was applied without verifying the approver's passkey against a pinned roster")
	}
}
