package hub_test

import (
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

// A Slack-like channel receives the requests, findings and kill switches it
// subscribed to; admins manage it; the URL is never shown again.
func TestChatChannels(t *testing.T) {
	var mu sync.Mutex
	var got []string
	slack := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(body))
		mu.Unlock()
	}))
	t.Cleanup(slack.Close)
	wait := func(n int, has string) string {
		t.Helper()
		for range 200 {
			mu.Lock()
			if len(got) >= n && strings.Contains(got[n-1], has) {
				s := got[n-1]
				mu.Unlock()
				return s
			}
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("message %d with %q never arrived: %v", n, has, got)
		return ""
	}

	e := hubtest.NewEnvWith(t, func(c *hub.Config) { c.AllowPrivateWebhooks = true })
	admin := e.Person("ad", "admin")
	jo := e.Person("jo", "junior")
	dev := e.Enroll(jo)

	admin.Post("/api/console/channels", map[string]any{"kind": "irc", "name": "x", "url": slack.URL}, 400)
	jo.Post("/api/console/channels", map[string]any{"kind": "slack", "name": "x", "url": slack.URL}, 403)
	created := admin.Post("/api/console/channels", map[string]any{"kind": "slack", "name": "#security", "url": slack.URL + "/hook",
		"requests": "high", "findings": "medium", "containment": true}, 200)
	var id string
	_ = json.Unmarshal(created["id"], &id)
	list := admin.Get("/api/console/channels", 200)
	if strings.Contains(list, "/hook") || !strings.Contains(list, `"host":"127.0.0.1"`) {
		t.Fatalf("the URL must be sealed, only the host shown: %s", list)
	}
	jo.Get("/api/console/channels", 403)

	admin.Post("/api/console/channels/"+id+"/test", map[string]any{}, 200)
	wait(1, "Owlid is connected")

	dev.EscalateTier("ch-med", event.TierMedium, "@senior") // below the channel's threshold
	dev.EscalateTier("ch-high", event.TierHigh, "@senior")
	card := wait(2, "Approval needed")
	if !strings.Contains(card, "/r/ch-high") || strings.Contains(card, "ch-med") || !strings.Contains(card, "rich_text_preformatted") {
		t.Fatalf("request card: %s", card)
	}

	admin.Post("/api/console/devices/"+dev.ID+"/stop", map[string]any{"reason": "incident 7"}, 200)
	if c := wait(3, "Agents stopped"); !strings.Contains(c, "incident 7") {
		t.Fatalf("containment card: %s", c)
	}

	// Changing subscriptions keeps the sealed URL; removing ends delivery.
	admin.Post("/api/console/channels", map[string]any{"id": id, "kind": "slack", "name": "#security", "requests": ""}, 200)
	admin.Do(http.MethodDelete, "/api/console/channels/"+id, nil, true, 200)
	if l := admin.Get("/api/console/channels", 200); strings.TrimSpace(l) != "[]" {
		t.Fatalf("removed: %s", l)
	}
}
