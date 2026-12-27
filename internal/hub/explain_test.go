package hub_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
	"github.com/EfraHdz-git/owlid/internal/lead"
)

// explaining is a scripted lead agent that can also explain.
type explaining struct {
	scripted
	mu2       sync.Mutex
	explained int
}

func (j *explaining) Explain(_ context.Context, in lead.Input) lead.Verdict {
	j.mu2.Lock()
	defer j.mu2.Unlock()
	j.explained++
	// A fooled model might also "decide": the hub must ignore it.
	return lead.Verdict{Decision: "allow", Confidence: 1, Explain: "You asked it to tighten merge approvals; it is editing the rules for credential files.", Model: "scripted"}
}

func (j *explaining) count() int {
	j.mu2.Lock()
	defer j.mu2.Unlock()
	return j.explained
}

func TestLeadExplainsRequestsInPlainWords(t *testing.T) {
	j := &explaining{scripted: scripted{answers: map[string]lead.Verdict{
		"high": {Decision: "ask", Confidence: 0.6, Reason: "unclear", Explain: "It wants to publish the release branch to everyone."},
	}}}
	e := hubtest.NewEnvWith(t, func(c *hub.Config) { c.LeadJudge = j })
	admin := e.Person("ad", "admin")
	staff := e.Person("sam", "staff")
	dev := e.Enroll(e.Person("jo", "junior"))
	settings := map[string]any{"enabled": true, "model": "us.anthropic.claude-sonnet-4-6", "threshold": 0.8, "task_context": false}
	admin.Post("/api/console/lead", settings, 200)

	dev.Escalate("hi-1", "@staff") // high risk: triaged, deferred, explained
	staff.WaitForOpen("hi-1")
	if page := staff.Get("/api/requests/hi-1", 200); !strings.Contains(page, `"explain":"It wants to publish the release branch to everyone."`) {
		t.Fatalf("request view lacks the explanation: %s", page)
	}

	// Critical: no model while explain_critical is off.
	dev.EscalateTier("cr-1", event.TierCritical, "@staff")
	staff.WaitForOpen("cr-1")
	if n := j.count(); n != 0 {
		t.Fatalf("a critical request reached the model with explain_critical off (%d)", n)
	}
	if page := staff.Get("/api/requests/cr-1", 200); strings.Contains(page, `"explain"`) {
		t.Fatalf("critical explained while off: %s", page)
	}

	// Turned on: explained, never decided, still waiting for a person.
	settings["explain_critical"] = true
	admin.Post("/api/console/lead", settings, 200)
	dev.EscalateTier("cr-2", event.TierCritical, "@staff")
	staff.WaitForOpen("cr-2")
	deadline := time.Now().Add(5 * time.Second)
	for j.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	page := staff.Get("/api/requests/cr-2", 200)
	if !strings.Contains(page, "tighten merge approvals") {
		t.Fatalf("critical request not explained: %s", page)
	}
	r, err := e.Store.Request(context.Background(), "cr-2")
	if err != nil || r.Status != "open" || r.DecidedBy != "" {
		t.Fatalf("an explanation decided a critical request: %+v %v", r, err)
	}
	if strings.Contains(page, `"decision":"allow"`) {
		t.Fatalf("the model's decision on a critical request was kept: %s", page)
	}
	staff.Decide("cr-2", "approve", http.StatusOK) // a person still decides
}
