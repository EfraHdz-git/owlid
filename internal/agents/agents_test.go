package agents

import (
	"os"
	"strings"
	"testing"
)

func TestRegistryLifecycle(t *testing.T) {
	r := Open(File(t.TempDir()))
	key, err := r.Add(Agent{ID: "invoice-bot", Owner: "maria", Process: "accounts-payable"})
	if err != nil || !strings.HasPrefix(key, KeyPrefix) {
		t.Fatalf("add: %q %v", key, err)
	}
	if a, ok := r.Authenticate(key); !ok || a.ID != "invoice-bot" || a.Owner != "maria" {
		t.Fatalf("authenticate: %+v %v", a, ok)
	}
	if _, ok := r.Authenticate(key + "x"); ok {
		t.Fatal("wrong key accepted")
	}
	data, _ := os.ReadFile(r.path)
	if strings.Contains(string(data), key) {
		t.Fatal("the key itself was stored")
	}

	if err := r.SetDisabled("invoice-bot", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Authenticate(key); ok {
		t.Fatal("a disabled agent's key still works")
	}
	_ = r.SetDisabled("invoice-bot", false)
	newer, err := r.Rotate("invoice-bot")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Authenticate(key); ok {
		t.Fatal("the old key works after rotate")
	}
	if _, ok := r.Authenticate(newer); !ok {
		t.Fatal("the new key does not work")
	}

	// Another process (the CLI) changes the file: the daemon sees it.
	other := Open(r.path)
	if err := other.Remove("invoice-bot"); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Authenticate(newer); ok {
		t.Fatal("a removed agent's key still works")
	}
}

func TestRegistryRules(t *testing.T) {
	r := Open(File(t.TempDir()))
	for _, a := range []Agent{{ID: "Bad_ID", Owner: "x"}, {ID: "ok-id"}, {ID: "x", Owner: "y"}} {
		if _, err := r.Add(a); err == nil {
			t.Errorf("accepted %+v", a)
		}
	}
	if _, err := r.Add(Agent{ID: "ok-id", Owner: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Add(Agent{ID: "ok-id", Owner: "y"}); err == nil {
		t.Error("duplicate id accepted")
	}
	if err := r.SetDisabled("missing", true); err != ErrUnknown {
		t.Errorf("unknown id: %v", err)
	}
}
