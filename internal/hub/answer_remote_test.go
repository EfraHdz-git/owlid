package hub_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
	"github.com/EfraHdz-git/owlid/internal/policy"
)

const jo = "523300000001"

func askRemote(dev *hubtest.Device, id string, tier event.Tier) {
	dev.Call(http.MethodPost, "/device/v1/requests", approval.Request{ID: id, Created: time.Now(),
		ToolCall: event.ToolCall{ID: id, Agent: event.AgentClaudeCode, Tool: "AskUserQuestion", Kind: event.KindQuestion, Cwd: "/repo",
			Normalized: event.Normalized{Questions: []event.Question{{Question: "Which framework?", Options: []string{"React", "Vue"}}}}},
		Hit: policy.Hit{RuleID: "agent.question", Tier: tier, Message: "The agent is asking you."}}, 200)
}

func answeredWith(t *testing.T, dev *hubtest.Device, id string) string {
	t.Helper()
	for range 100 {
		for _, d := range dev.Decisions() {
			if d.RequestID == id && d.Approved {
				return d.Answers["Which framework?"]
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return ""
}

var answerCodeRe = regexp.MustCompile(`Code (\d{6}) answers`)

// An assistant answers a question with a WhatsApp code bound to the exact
// answers: a swapped answer, an invented option or a high-risk question
// never goes through.
func TestQuestionAnsweredFromAnAssistant(t *testing.T) {
	e, wa := buttonsEnv(t)
	person := e.PersonWithPhone("jo", "junior", jo)
	dev := e.Enroll(person)
	access, _ := connect(t, e, person)
	s := session(t, e, access)
	askRemote(dev, "q-1", event.TierMedium)

	if _, isErr := call(t, s, "answer", map[string]any{"id": "q-1", "answers": map[string]string{"Which framework?": "rm -rf /"}}); !isErr {
		t.Fatal("an answer outside the agent's options must be refused before any code is sent")
	}
	if text, _ := call(t, s, "answer", map[string]any{"id": "q-1", "answers": map[string]string{"Which framework?": "Vue"}}); !strings.Contains(text, "code was sent") {
		t.Fatalf("first call sends a code: %s", text)
	}
	wa.mu.Lock()
	data, _ := json.Marshal(wa.sent)
	wa.mu.Unlock()
	m := answerCodeRe.FindStringSubmatch(string(data))
	if m == nil || !strings.Contains(string(data), "Vue") {
		t.Fatalf("the code message names the answer: %s", data)
	}
	if _, isErr := call(t, s, "answer", map[string]any{"id": "q-1", "answers": map[string]string{"Which framework?": "React"}, "code": m[1]}); !isErr {
		t.Fatal("a code confirms only the answers it was sent for")
	}
	if text, isErr := call(t, s, "answer", map[string]any{"id": "q-1", "answers": map[string]string{"Which framework?": "Vue"}, "code": m[1]}); isErr {
		t.Fatalf("answer with the code: %s", text)
	}
	if got := answeredWith(t, dev, "q-1"); got != "Vue" {
		t.Fatalf("the device receives the answer: %q", got)
	}

	askRemote(dev, "q-high", event.TierHigh)
	if text, isErr := call(t, s, "answer", map[string]any{"id": "q-high", "answers": map[string]string{"Which framework?": "Vue"}}); !isErr {
		t.Fatalf("high-risk questions stay at the agent's prompt: %s", text)
	}
}

// With the question template, WhatsApp shows a button per option; a tap
// answers, and a payload forwarded from another phone is refused.
func TestQuestionAnsweredFromWhatsApp(t *testing.T) {
	wa := &fakeWA{}
	api := httptest.NewServer(http.HandlerFunc(wa.handler))
	t.Cleanup(api.Close)
	e := hubtest.NewEnvWith(t, func(c *hub.Config) {
		c.WhatsApp = &config.WhatsApp{PhoneNumberID: "123", Token: "tok", Template: "plain", BaseURL: api.URL}
		c.Buttons = &hub.Buttons{TemplateQuick: "owlid_request_quick", TemplateReview: "owlid_request_review", TemplateQuestion: "owlid_question", RelaySecret: relaySecret}
	})
	dev := e.Enroll(e.PersonWithPhone("jo", "junior", jo))
	askRemote(dev, "q-wa", event.TierMedium)

	payloads := wa.payloads(t, jo)
	if payloads["a1"] == "" || payloads["a2"] == "" || payloads["none"] == "" {
		t.Fatalf("a button per option (and inert spares): %v", payloads)
	}
	if code := relay(t, e, "523399999999", payloads["a2"], relaySecret); code != 200 || answeredWith(t, dev, "q-wa") != "" {
		t.Fatal("a payload tapped on another phone must not answer")
	}
	relay(t, e, jo, payloads["a2"], relaySecret)
	if got := answeredWith(t, dev, "q-wa"); got != "Vue" {
		t.Fatalf("the tap answers with option 2: %q", got)
	}
}
