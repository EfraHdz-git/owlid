package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/policy"
)

type graphCall struct {
	path, auth string
	body       struct {
		To       string `json:"to"`
		Type     string `json:"type"`
		Template struct {
			Name     string            `json:"name"`
			Language map[string]string `json:"language"`
			Comps    []struct {
				Type   string    `json:"type"`
				Params []waParam `json:"parameters"`
			} `json:"components"`
		} `json:"template"`
	}
}

func fakeGraph(t *testing.T, failFor string) (*httptest.Server, *[]graphCall, *sync.Mutex) {
	t.Helper()
	var calls []graphCall
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var c graphCall
		c.path, c.auth = r.URL.Path, r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&c.body)
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
		if c.body.To == failFor {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"Recipient not in allowed list","code":131030}}`))
			return
		}
		_, _ = w.Write([]byte(`{"messages":[{"id":"wamid.X"}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, &mu
}

func waRequest() approval.Request {
	return approval.Request{ID: "req42", ToolCall: event.ToolCall{Agent: event.AgentClaudeCode, Tool: "Bash", Cwd: "/w/payments",
		Normalized: event.Normalized{Command: "DB_PASSWORD=hunter2 psql -c 'drop table x'\n  && echo\tdone"}},
		Hit: policy.Hit{Tier: event.TierHigh, RuleID: "database.client"}}
}

func TestWhatsAppTemplatePayload(t *testing.T) {
	srv, calls, mu := fakeGraph(t, "")
	w := NewWhatsApp(config.WhatsApp{PhoneNumberID: "123", Token: "tok", To: []string{"5215512345678"},
		Template: "aviso_escuela_txt", Language: "es_MX", BaseURL: srv.URL}, "laptop")
	if err := w.Notify(context.Background(), waRequest()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	c := (*calls)[0]
	if c.path != "/v21.0/123/messages" || c.auth != "Bearer tok" || c.body.Type != "template" ||
		c.body.Template.Name != "aviso_escuela_txt" || c.body.Template.Language["code"] != "es_MX" {
		t.Fatalf("request: %+v", c)
	}
	params := c.body.Template.Comps[0].Params
	if len(params) != 2 || !strings.Contains(params[0].Text, "high") {
		t.Fatalf("params: %+v", params)
	}
	summary := params[1].Text
	for _, bad := range []string{"\n", "\t", "    ", "hunter2"} {
		if strings.Contains(summary, bad) {
			t.Errorf("summary contains %q: %q", bad, summary)
		}
	}
	for _, want := range []string{"payments", "owlid approve req42", "laptop", "High risk: no rule covers this action"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary missing %q: %q", want, summary)
		}
	}
	// Plain words for a phone: no raw command and no rule names.
	for _, bad := range []string{"drop table", "database.client", "psql -c"} {
		if strings.Contains(summary, bad) {
			t.Errorf("summary has %q: %q", bad, summary)
		}
	}
}

func TestWhatsAppPartialAndTotalFailure(t *testing.T) {
	srv, _, _ := fakeGraph(t, "111")
	ok := NewWhatsApp(config.WhatsApp{PhoneNumberID: "1", Token: "t", To: []string{"111", "222"}, Template: "x", BaseURL: srv.URL}, "m")
	if err := ok.Test(context.Background()); err != nil {
		t.Fatalf("one good recipient should succeed: %v", err)
	}
	bad := NewWhatsApp(config.WhatsApp{PhoneNumberID: "1", Token: "t", To: []string{"111"}, Template: "x", BaseURL: srv.URL}, "m")
	err := bad.Test(context.Background())
	if err == nil || !strings.Contains(err.Error(), "131030") || strings.Contains(err.Error(), "111:") {
		t.Fatalf("err=%v (want Meta's code, masked number)", err)
	}
}

func TestTemplateSafe(t *testing.T) {
	got := templateSafe("a\nb\tc      d" + strings.Repeat("x", 2000))
	if strings.ContainsAny(got, "\n\t") || strings.Contains(got, "    ") || len(got) > 1024 {
		t.Fatalf("not template safe: %q...", got[:40])
	}
}

type stubChannel struct{ err error }

func (s stubChannel) Notify(context.Context, approval.Request) error { return s.err }
func (s stubChannel) Test(context.Context) error                     { return s.err }

func TestMultiSucceedsIfAnyChannelDelivers(t *testing.T) {
	down := errors.New("down")
	m := Multi{{"ntfy", stubChannel{down}}, {"whatsapp", stubChannel{}}}
	if err := m.Notify(context.Background(), approval.Request{}); err != nil {
		t.Fatalf("err=%v", err)
	}
	all := Multi{{"ntfy", stubChannel{down}}, {"whatsapp", stubChannel{down}}}
	if err := all.Test(context.Background()); err == nil || !strings.Contains(err.Error(), "whatsapp: down") {
		t.Fatalf("err=%v", err)
	}
	if m.Names() != "ntfy + whatsapp" {
		t.Fatalf("names %q", m.Names())
	}
	if err := (Multi{}).Notify(context.Background(), approval.Request{}); err == nil {
		t.Fatal("empty Multi must fail")
	}
}
