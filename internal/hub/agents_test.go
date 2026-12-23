package hub_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
)

func report(t *testing.T, d *hubtest.Device, agents ...hub.DeviceAgent) hub.AgentSync {
	t.Helper()
	var out hub.AgentSync
	if err := json.Unmarshal(d.Call(http.MethodPost, "/device/v1/agents", hub.AgentReport{Agents: agents}, 200), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func suspended(s hub.AgentSync, id string) string {
	for _, x := range s.Suspended {
		if x.ID == id {
			return x.Reason
		}
	}
	return ""
}

func listAgents(t *testing.T, p *hubtest.Person) []hub.RegisteredAgent {
	t.Helper()
	var out struct {
		Agents []hub.RegisteredAgent `json:"agents"`
	}
	if err := json.Unmarshal([]byte(p.Get("/api/console/agents", 200)), &out); err != nil {
		t.Fatal(err)
	}
	return out.Agents
}

// Gateways report their agents (never keys); the console shows them with
// owner, process, gateway and last use; the hub suspends, never grants.
func TestAgentRegistry(t *testing.T) {
	e := hubtest.NewEnv(t)
	admin := e.Person("ad", "admin")
	maria := e.Person("maria", "senior")
	other := e.Person("li", "junior")
	gw := e.Enroll(e.Person("svc-gateway", "staff"))
	now := time.Now().UTC().Truncate(time.Second)
	bot := hub.DeviceAgent{ID: "invoice-bot", Owner: "maria", Process: "accounts-payable", KeyHint: "x9Qa", Created: now, LastUsed: now}
	ghost := hub.DeviceAgent{ID: "old-bot", Owner: "bob", Process: "sales", Created: now}

	sync := report(t, gw, bot, ghost)
	if suspended(sync, "invoice-bot") != "" || !strings.Contains(suspended(sync, "old-bot"), "not a person on the team") {
		t.Fatalf("first sync: %+v", sync)
	}
	list := listAgents(t, admin)
	if len(list) != 2 || list[0].ID != "invoice-bot" || list[0].Status != "active" || list[0].Gateway == "" || !list[0].LastUsed.Equal(now) || list[1].Status != "orphan" {
		t.Fatalf("admin view: %+v", list)
	}
	if raw := admin.Get("/api/console/agents", 200); strings.Contains(raw, "owlid_agent_") || strings.Contains(raw, "key_hash") {
		t.Fatalf("a key reached the hub's view: %s", raw)
	}
	if mine := listAgents(t, maria); len(mine) != 1 || mine[0].ID != "invoice-bot" {
		t.Fatalf("owner sees only their agents: %+v", mine)
	}
	if theirs := listAgents(t, other); len(theirs) != 0 {
		t.Fatalf("someone else's agents leaked: %+v", theirs)
	}

	gid := list[0].GatewayID
	other.Post("/api/console/agents/"+gid+"/invoice-bot/suspend", map[string]string{}, http.StatusForbidden)
	maria.Post("/api/console/agents/"+gid+"/invoice-bot/suspend", map[string]string{"reason": "vendor list under review"}, 200)
	if r := suspended(report(t, gw, bot, ghost), "invoice-bot"); r != "vendor list under review" {
		t.Fatalf("suspension not sent to the gateway: %q", r)
	}
	maria.Post("/api/console/agents/"+gid+"/invoice-bot/resume", map[string]string{}, http.StatusForbidden)
	admin.Post("/api/console/agents/"+gid+"/invoice-bot/resume", map[string]string{}, 200)
	if r := suspended(report(t, gw, bot, ghost), "invoice-bot"); r != "" {
		t.Fatalf("still suspended after resume: %q", r)
	}

	// The gateway stops reporting an agent: it leaves the registry.
	report(t, gw, bot)
	if list := listAgents(t, admin); len(list) != 1 {
		t.Fatalf("removed agent still listed: %+v", list)
	}
}

// Offboarding: removing the owner suspends their agents at the next sync.
func TestRemovingTheOwnerSuspendsTheirAgents(t *testing.T) {
	e := hubtest.NewEnv(t)
	admin := e.Person("ad", "admin")
	e.Person("maria", "senior")
	gw := e.Enroll(e.Person("svc-gateway", "staff"))
	bot := hub.DeviceAgent{ID: "invoice-bot", Owner: "maria", Process: "accounts-payable", Created: time.Now()}
	if s := report(t, gw, bot); len(s.Suspended) != 0 {
		t.Fatalf("before: %+v", s)
	}
	admin.Post("/api/console/people/maria/remove", map[string]any{}, 200)
	if r := suspended(report(t, gw, bot), "invoice-bot"); !strings.Contains(r, "maria is not a person on the team") {
		t.Fatalf("owner removed, agent not suspended: %q", r)
	}
}

func TestAgentReportLimits(t *testing.T) {
	e := hubtest.NewEnv(t)
	gw := e.Enroll(e.Person("svc-gateway", "staff"))
	many := make([]hub.DeviceAgent, 501)
	for i := range many {
		many[i] = hub.DeviceAgent{ID: "a", Owner: "x"}
	}
	gw.Call(http.MethodPost, "/device/v1/agents", hub.AgentReport{Agents: many}, http.StatusBadRequest)
}
