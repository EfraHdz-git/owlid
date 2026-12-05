package hubclient

import (
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
	"github.com/EfraHdz-git/owlid/internal/trust"
)

// The two-person rule end to end: a staff profile's infrastructure change
// runs only after two different people approved it with their passkeys, and
// the device verifies both itself.
func TestTwoPersonRuleOnTheDevice(t *testing.T) {
	var st, kay *hubtest.Person
	r := newRig(t, "staff", func(e *hubtest.Env) {
		st, kay = e.Person("st", "staff"), e.Person("kay", "staff")
		e.Person("signer", "admin").SignRoster(200)
	})
	ts, err := trust.Open(r.home, r.e.Public)
	if err != nil {
		t.Fatal(err)
	}
	_ = ts.OpenFirstUse() // owlid login
	r.c.UseTrust(ts)
	if _, err := r.c.RefreshRoster(r.ctx); err != nil {
		t.Fatal(err)
	}

	id := event.NewID(time.Now())
	done := make(chan event.Decision, 1)
	go func() {
		done <- r.d.Decide(r.ctx, &event.ToolCall{ID: id, Time: time.Now(), Agent: event.AgentClaudeCode, SessionID: "s1", Cwd: r.home,
			Tool: "Bash", Kind: event.KindShell, Normalized: event.Normalized{Command: "terraform apply"}})
	}()
	st.WaitForOpen(id)
	st.Decide(id, "approve", 200) // one of two
	select {
	case dec := <-done:
		t.Fatalf("ran after one approval: %+v", dec)
	case <-time.After(300 * time.Millisecond):
	}
	if _, ok := st.Do("POST", "/api/requests/"+id+"/decide/begin", []byte(`{"action":"approve"}`), true, 409)["error"]; !ok {
		t.Fatal("the same person cannot approve twice")
	}
	// A forged completion (a cosigner without their passkey) is refused here.
	if err := r.d.ResolveFromHub(hub.Decision{RequestID: id, Approved: true, By: "kay", Via: hub.ViaPasskey, Cosigners: []hub.Cosign{{By: "st"}}}); err == nil {
		t.Fatal("a cosigner without passkey evidence was accepted")
	}
	kay.Decide(id, "approve", 200)
	dec := <-done
	if dec.Outcome != event.OutcomeAllow {
		t.Fatalf("two approvals, both verified on the device: %+v", dec)
	}
}
