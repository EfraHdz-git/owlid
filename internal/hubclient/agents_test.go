package hubclient

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/agents"
	"github.com/EfraHdz-git/owlid/internal/hub"
)

func TestAgentSyncAppliesSuspensions(t *testing.T) {
	reg := agents.Open(agents.File(t.TempDir()))
	key, _ := reg.Add(agents.Agent{ID: "invoice-bot", Owner: "maria", Process: "accounts-payable"})
	_, _ = reg.Add(agents.Agent{ID: "helper", Owner: "li"})
	reg.Authenticate(key)

	status := http.StatusOK
	var got hub.AgentReport
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/device/v1/agents" || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"device revoked"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(hub.AgentSync{Suspended: []hub.AgentSuspension{{ID: "helper", Reason: "its owner li is not a person on the team"}}})
	}))
	defer srv.Close()
	pub, _, _ := ed25519.GenerateKey(nil)
	c, err := New(&Link{URL: srv.URL, DeviceID: "d1", Token: "tok", HubKey: base64.StdEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)

	c.syncAgentsOnce(context.Background(), log, reg)
	if len(got.Agents) != 2 || got.Agents[1].ID != "invoice-bot" || got.Agents[1].LastUsed.IsZero() {
		t.Fatalf("report: %+v", got)
	}
	raw, _ := json.Marshal(got)
	if json.Valid(raw) && containsKey(string(raw)) {
		t.Fatalf("a key was reported: %s", raw)
	}
	if reg.HubSuspension("helper") == "" || reg.HubSuspension("invoice-bot") != "" {
		t.Fatal("suspensions not applied as sent")
	}

	status = http.StatusUnauthorized // the gateway was revoked
	c.syncAgentsOnce(context.Background(), log, reg)
	if _, ok := reg.Authenticate(key); ok {
		t.Fatal("a revoked gateway still serves its agents")
	}

	status = http.StatusInternalServerError // hub trouble: keep what we had
	c.syncAgentsOnce(context.Background(), log, reg)
	if reg.HubSuspension("invoice-bot") == "" {
		t.Fatal("a hub error lifted the suspensions")
	}
}

func containsKey(s string) bool {
	for i := 0; i+len(agents.KeyPrefix) <= len(s); i++ {
		if s[i:i+len(agents.KeyPrefix)] == agents.KeyPrefix {
			return true
		}
	}
	return false
}
