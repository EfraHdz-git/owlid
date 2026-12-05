package hub_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
)

func TestClaudeRoutineFiredForApprovers(t *testing.T) {
	var mu sync.Mutex
	var fired []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var in struct{ Text string }
		_ = json.Unmarshal(body, &in)
		mu.Lock()
		fired = append(fired, r.URL.Path+"|"+r.Header.Get("Authorization")+"|"+r.Header.Get("anthropic-beta")+"|"+in.Text)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"type":"routine_fire","claude_code_session_id":"s","claude_code_session_url":"u"}`))
	}))
	t.Cleanup(api.Close)
	e := hubtest.NewEnvWith(t, func(c *hub.Config) { c.ClaudeAPI = api.URL })
	junior := e.Person("jo", "junior")
	e.Person("st", "staff")
	ctx := context.Background()
	for name, tok := range map[string]string{"st": "sk-ant-oat01-staff", "jo": "sk-ant-oat01-junior"} {
		u, _ := e.Store.UserByName(ctx, name)
		if err := e.Store.SetClaudeRoutine(ctx, u.ID, "trig_"+name, tok); err != nil {
			t.Fatal(err)
		}
	}
	dev := e.Enroll(junior)
	dev.EscalateTier("cl-1", event.TierHigh, "@staff")
	for range 100 {
		mu.Lock()
		n := len(fired)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	var requests []string // the enrollment notice ("a machine was linked") is not a request alert
	for _, f := range fired {
		if !strings.Contains(f, "was linked to your Owlid account") {
			requests = append(requests, f)
		}
	}
	fired = requests
	if len(fired) != 1 {
		t.Fatalf("only the approver's routine fires (never the requester's): %v", fired)
	}
	got := fired[0]
	for _, want := range []string{"/v1/claude_code/routines/trig_st/fire", "Bearer sk-ant-oat01-staff", "experimental-cc-routine-2026-04-01", "Owlid request cl-1", "/r/cl-1"} {
		if !strings.Contains(got, want) {
			t.Fatalf("fire %q lacks %q", got, want)
		}
	}
}
