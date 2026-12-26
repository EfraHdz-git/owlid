package hub_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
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
	bot := hub.DeviceAgent{ID: "invoice-bot", Owner: "maria", Process: "accounts-payable", KeyHint: "x9Qa", Created: now, LastUsed: now, Tools: []string{"erp__read_*"}}
	ghost := hub.DeviceAgent{ID: "old-bot", Owner: "bob", Process: "sales", Created: now}

	sync := report(t, gw, bot, ghost)
	if suspended(sync, "invoice-bot") != "" || !strings.Contains(suspended(sync, "old-bot"), "not a person on the team") {
		t.Fatalf("first sync: %+v", sync)
	}
	list := listAgents(t, admin)
	if len(list) != 2 || list[0].ID != "invoice-bot" || list[0].Status != "active" || list[0].Gateway == "" || !list[0].LastUsed.Equal(now) ||
		len(list[0].Tools) != 1 || list[0].Tools[0] != "erp__read_*" || list[1].Status != "orphan" || list[1].Tools == nil {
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

// "@person:<name>" (an agent's owner, from "@owner") is one person: no
// role, however high, satisfies it, and the gateway's owner still cannot
// approve requests from their own gateway.
func TestRoutedToOnePerson(t *testing.T) {
	e := hubtest.NewEnv(t)
	admin := e.Person("ad", "admin")
	maria := e.Person("maria", "junior")
	staff := e.Person("sam", "staff")
	gw := e.Enroll(e.Person("svc-gateway", "staff"))

	gw.Escalate("pay-1", "@person:maria")
	inbox := func(p *hubtest.Person) string {
		return string(p.Do(http.MethodGet, "/api/inbox", nil, false, 200)["open"])
	}
	if !strings.Contains(inbox(maria), "pay-1") || strings.Contains(inbox(staff), "pay-1") || strings.Contains(inbox(admin), "pay-1") {
		t.Fatal("only the named person sees a request routed to them")
	}
	admin.Decide("pay-1", "approve", http.StatusForbidden)
	staff.Decide("pay-1", "approve", http.StatusForbidden)
	maria.Decide("pay-1", "approve", 200)
	if ds := gw.Decisions(); len(ds) != 1 || !ds[0].Approved || ds[0].By != "maria" {
		t.Fatalf("decision: %+v", ds)
	}

	for _, groups := range [][]string{{"@person:"}, {"@person:mari"}, {"@person:maria-x"}} {
		if (&hub.User{Name: "maria", Role: "admin"}).CanApprove(groups) {
			t.Errorf("%v matched maria", groups)
		}
	}
	if !(&hub.User{Name: "Maria", Role: "junior"}).CanApprove([]string{"@person:maria"}) {
		t.Error("names are case-insensitive")
	}
}

// The approval page and the console show the agent's stated intent and
// Owlid's own summary above the exact action.
func TestRequestsCarryPlainWords(t *testing.T) {
	e := hubtest.NewEnv(t)
	jo := e.Person("jo", "junior")
	staff := e.Person("sam", "staff")
	admin := e.Person("ad", "admin")
	dev := e.Enroll(jo)
	req := hubtest.ForcePush("pw-1", event.TierHigh, "@staff")
	req.ToolCall.SetIntent("Publish the release branch")
	dev.Call(http.MethodPost, "/device/v1/requests", req, 200)
	staff.WaitForOpen("pw-1")
	page := staff.Get("/api/requests/pw-1", 200)
	if !strings.Contains(page, `"intent":"Publish the release branch"`) || !strings.Contains(page, `"sees":"Runs git; writes no files"`) {
		t.Fatalf("request view: %s", page)
	}
	if list := admin.Get("/api/console/requests", 200); !strings.Contains(list, `"intent":"Publish the release branch"`) {
		t.Fatalf("console list: %s", list)
	}
}
