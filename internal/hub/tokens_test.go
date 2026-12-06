package hub_test

import (
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
	"github.com/EfraHdz-git/owlid/internal/tokens"
)

// Devices' token counts sum per person, model and day; the hub prices
// them, with admin overrides; admins and staff see the team, a junior only
// their own; the assistant tool answers the same.
func TestTokenUsage(t *testing.T) {
	e := hubtest.NewEnvWith(t, func(c *hub.Config) {
		c.Prices = tokens.Prices{"gpt-6.2-sol": {Input: 1, Output: 10, CacheRead: 0.1}}
	})
	admin := e.Person("ad", "admin")
	jo, kim := e.Person("jo", "junior"), e.Person("kim", "senior")
	a, b := e.Enroll(jo), e.Enroll(kim)
	day := time.Now().UTC().Format("2006-01-02")
	row := func(model string, in, read, out int64) tokens.Row {
		return tokens.Row{Day: day, Agent: "claude-code", Model: model, Project: "app", Sessions: 1,
			Totals: tokens.Totals{Calls: 10, Input: in, CacheRead: read, Output: out}}
	}
	a.Call(http.MethodPost, "/device/v1/tokens", map[string]any{"days": []tokens.Row{row("claude-opus-5-5", 1e6, 0, 1e6)}}, 200)
	// Sent again (the hourly report repeats days): replaced, not added.
	a.Call(http.MethodPost, "/device/v1/tokens", map[string]any{"days": []tokens.Row{row("claude-opus-5-5", 1e6, 0, 1e6)}}, 200)
	codex := row("gpt-6.2-sol", 1e6, 1e6, 0)
	codex.Agent = "codex"
	unknown := row("some-new-model", 500, 0, 0)
	b.Call(http.MethodPost, "/device/v1/tokens", map[string]any{"days": []tokens.Row{codex, unknown,
		{Day: "not a day", Agent: "x", Model: "y", Project: "z"}}}, 200)

	var out struct {
		Summary tokens.Summary `json:"summary"`
		Team    bool           `json:"team"`
	}
	_ = json.Unmarshal([]byte(get(t, admin, "/api/console/tokens?days=7&by=person", 200)), &out)
	if !out.Team || len(out.Summary.Groups) != 2 {
		t.Fatalf("admin sees the team: %+v", out)
	}
	byName := map[string]tokens.Group{}
	for _, g := range out.Summary.Groups {
		byName[g.Name] = g
	}
	// jo: 1M input at $4 + 1M output at $20 on Opus 5.5.
	if g := byName["jo"]; math.Abs(g.Cost-24) > 1e-9 || g.Tokens != 2e6 || g.Calls != 10 {
		t.Fatalf("jo: %+v", g)
	}
	// kim: codex at the admin's price ($1 + $0.10), and an unpriced model counted in tokens only.
	if g := byName["kim"]; math.Abs(g.Cost-1.1) > 1e-9 || g.Unpriced != 500 || g.Tokens != 2e6+500 {
		t.Fatalf("kim: %+v", g)
	}
	if len(out.Summary.Unpriced) != 1 || out.Summary.Unpriced[0] != "some-new-model" {
		t.Fatalf("unpriced models are named: %v", out.Summary.Unpriced)
	}

	// A junior sees their own usage only.
	_ = json.Unmarshal([]byte(get(t, jo, "/api/console/tokens?days=7&by=model", 200)), &out)
	if out.Team || len(out.Summary.Groups) != 1 || out.Summary.Groups[0].Name != "claude-opus-5-5" {
		t.Fatalf("junior's own view: %+v", out)
	}

	// The assistant tool answers for the admin, team-wide.
	access, _ := connect(t, e, admin)
	text, isErr := call(t, session(t, e, access), "token_usage", map[string]any{"days": 7, "by": "model"})
	if isErr || !strings.Contains(text, "claude-opus-5-5") || !strings.Contains(text, "$24.00") || !strings.Contains(text, "some-new-model") {
		t.Fatalf("assistant answer: %s", text)
	}

	// Reports off: nothing more is stored.
	admin.Post("/api/console/reports", map[string]any{"enabled": false}, 200)
	if body := a.Call(http.MethodPost, "/device/v1/tokens", map[string]any{"days": []tokens.Row{row("claude-haiku-5-5", 1, 0, 0)}}, 200); !strings.Contains(string(body), `"stored":0`) {
		t.Fatalf("reports off: %s", body)
	}
}
