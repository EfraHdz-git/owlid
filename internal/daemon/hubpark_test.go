package daemon

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
)

type stubHub struct {
	mu   sync.Mutex
	sent []approval.Request
}

func (h *stubHub) Notify(_ context.Context, r approval.Request) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sent = append(h.sent, r)
	return nil
}
func (h *stubHub) Close(context.Context, string) error                { return nil }
func (h *stubHub) User() string                                       { return "efraim" }
func (h *stubHub) URL() string                                        { return "https://hub.example.com" }
func (h *stubHub) VerifyPasskey(hub.Decision, approval.Request) error { return nil }
func (h *stubHub) RosterVersion() int                                 { return 1 }
func (h *stubHub) count() int                                         { h.mu.Lock(); defer h.mu.Unlock(); return len(h.sent) }

// An agent without its own prompt (Codex) escalating at the desk on a
// machine linked to a hub: a request only a passkey may approve goes to the
// hub, where the developer can approve it. Parked here it could never be
// approved (this machine refuses what needs a passkey).
func TestPasskeyRequestsAtTheDeskGoToTheHub(t *testing.T) {
	old := agentHold
	agentHold = 0
	t.Cleanup(func() { agentHold = old })
	d, _ := newDaemon(t)
	h := &stubHub{}
	d.SetHub(h)

	tc := shell(t.TempDir(), "git push --force")
	tc.Agent = event.AgentCodex
	dec := d.Decide(context.Background(), tc)
	if dec.Outcome != event.OutcomePark || !strings.Contains(dec.Reason, "waiting on the Owlid hub as request "+tc.ID) ||
		!strings.Contains(dec.Reason, "https://hub.example.com/r/"+tc.ID) {
		t.Fatalf("codex at the desk: %+v", dec)
	}
	if h.count() != 1 {
		t.Fatalf("the hub was not told (%d)", h.count())
	}
	if err := d.Resolve(tc.ID, true, "local:me", event.SurfaceLocalUI); err == nil {
		t.Fatal("a local surface approved a request that needs a passkey")
	}

	// Claude Code keeps its own prompt at the desk.
	cc := shell(t.TempDir(), "git push --force")
	if dec := d.Decide(context.Background(), cc); dec.Outcome != event.OutcomeAsk || h.count() != 1 {
		t.Fatalf("claude code at the desk: %+v (hub told %d)", dec, h.count())
	}
}
