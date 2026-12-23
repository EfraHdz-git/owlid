package agents

import (
	"os"
	"testing"
)

func TestHubSuspensions(t *testing.T) {
	r := Open(File(t.TempDir()))
	key, err := r.Add(Agent{ID: "invoice-bot", Owner: "maria"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Authenticate(key); !ok || r.LastUsed("invoice-bot").IsZero() {
		t.Fatal("key refused or use not recorded")
	}
	if err := r.SetHubSuspensions(map[string]string{"invoice-bot": "owner left the team"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Authenticate(key); ok {
		t.Fatal("a suspended agent's key works")
	}
	// Another process (a restart, or the CLI) still sees the suspension.
	if why := Open(r.path).HubSuspension("invoice-bot"); why != "owner left the team" {
		t.Fatalf("suspension not persisted: %q", why)
	}
	_ = r.SetHubSuspensions(map[string]string{}, "")
	if _, ok := r.Authenticate(key); !ok {
		t.Fatal("lifting the suspension did not restore the key")
	}
	_ = r.SetHubSuspensions(nil, "this gateway was revoked from the hub")
	if _, ok := r.Authenticate(key); ok {
		t.Fatal("a revoked gateway still serves agents")
	}
	// A damaged suspension file fails closed.
	if err := os.WriteFile(HubFile(r.path), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Authenticate(key); ok {
		t.Fatal("an unreadable suspension file lifted the suspensions")
	}
	if err := os.Remove(HubFile(r.path)); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Authenticate(key); !ok {
		t.Fatal("with no hub file (no hub link) the key must work")
	}
}
