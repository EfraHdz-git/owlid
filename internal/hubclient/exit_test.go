package hubclient

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/bundles"
	"github.com/EfraHdz-git/owlid/internal/daemon"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
	"github.com/EfraHdz-git/owlid/internal/paths"
	"github.com/EfraHdz-git/owlid/internal/trust"
)

// Phase 4 exit: a new developer logs in and their agents immediately have
// the company's tools, knowledge and guardrails for their profile;
// removing them from the team takes all of it away in one action.
func TestPhase4ExitNewDeveloperAndOffboarding(t *testing.T) {
	catalogRefreshNS.Store(int64(50 * time.Millisecond))
	t.Cleanup(func() { catalogRefreshNS.Store(int64(30 * time.Second)) })
	home, agents := t.TempDir(), t.TempDir()
	t.Setenv(paths.EnvHome, home)
	t.Setenv("OWLID_AGENT_HOME", agents)
	_ = os.MkdirAll(filepath.Join(agents, ".claude"), 0o700)
	_ = os.WriteFile(filepath.Join(home, "config.yaml"), []byte("profile: junior\n"), 0o600)

	// The company: a wiki MCP server, a rule, a signed team roster.
	srv := mcp.NewServer(&mcp.Implementation{Name: "wiki", Version: "1"}, nil)
	srv.AddTool(&mcp.Tool{Name: "read_page", Description: "Read a wiki page.", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "page"}}}, nil
		})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
	wiki := httptest.NewServer(h)
	t.Cleanup(wiki.Close)
	e := hubtest.NewEnvWith(t, func(c *hub.Config) { c.AllowPrivateWebhooks = true }) // test MCP servers are local http
	admin := e.Person("ad", "admin")
	admin.Post("/api/console/catalog", map[string]any{"name": "wiki", "title": "Wiki", "url": wiki.URL + "/mcp"}, 200)
	admin.Post("/api/console/catalog/wiki/discover", map[string]any{}, 200)
	admin.Post("/api/console/catalog/wiki/approve", map[string]any{"tools": []string{"read_page"}, "access": map[string]any{"junior": []string{"read_*"}}}, 200)
	admin.Post("/api/console/bundles", map[string]any{"name": "secrets", "title": "Secrets", "kind": "rules", "content": "Use Secrets Manager."}, 200)
	admin.PublishBundle("secrets", map[string]any{"title": "Secrets", "min_role": "junior", "classification": "internal", "content": "Use Secrets Manager."}, 200)

	// A new developer joins: an admin adds them, they log in (enroll).
	newDev := e.Person("nd", "junior")
	admin.SignRoster(200)
	dev := e.Enroll(newDev)
	c, err := New(&Link{URL: e.Srv.URL, DeviceID: dev.ID, Token: dev.Token, User: dev.User, HubKey: e.KeyB64})
	if err != nil {
		t.Fatal(err)
	}
	c.http = &http.Client{Transport: e.Srv.Client().Transport, Timeout: 15 * time.Second}
	ts, _ := trust.Open(home, e.Public)
	_ = ts.OpenFirstUse() // owlid login
	c.UseTrust(ts)
	if _, err := c.RefreshRoster(context.Background()); err != nil {
		t.Fatal(err)
	}
	key, _ := audit.LoadOrCreateKey(filepath.Join(home, "device.key"))
	store, _ := audit.Open(filepath.Join(home, "audit.db"), key)
	t.Cleanup(func() { _ = store.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	d := daemon.New(store, log)
	d.SetHub(c)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(d.Company().Close)
	go c.WatchCatalog(ctx, log, func(cat gateway.CompanyCatalog) { d.ApplyCatalog(ctx, cat) }, func(bc bundles.Context) { d.ApplyContext(ctx, bc) })

	claudeMD := filepath.Join(agents, ".claude", "CLAUDE.md")
	tools := func() []string {
		var out []string
		for _, s := range d.Company().List().Servers {
			for _, tl := range s.Tools {
				out = append(out, s.Name+"__"+tl.Name)
			}
		}
		return out
	}
	rules := func() string { b, _ := os.ReadFile(claudeMD); return string(b) }
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 200 && !ok(); i++ {
			time.Sleep(25 * time.Millisecond)
		}
		if !ok() {
			t.Fatalf("not reached: %s", what)
		}
	}
	// Immediately: tools, knowledge, guardrails.
	eventually("company tools", func() bool { return slices.Equal(tools(), []string{"wiki__read_page"}) })
	eventually("company rules in CLAUDE.md", func() bool { return strings.Contains(rules(), "Use Secrets Manager.") })
	g := gateway.New(gateway.Options{Agent: event.AgentClaudeCode, Cwd: home, Company: handlerSource{d}})
	gs, gc := mcp.NewInMemoryTransports()
	go func() { _ = g.Serve(ctx, gs) }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1"}, nil).Connect(ctx, gc, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tl, err := range cs.Tools(ctx, nil) {
		if err == nil {
			names = append(names, tl.Name)
		}
	}
	if !slices.Contains(names, "wiki__read_page") || !slices.Contains(names, gateway.SearchTool) {
		t.Fatalf("the new developer's agent tools: %v", names)
	}
	if dec := d.Decide(ctx, &event.ToolCall{ID: "x", Agent: event.AgentClaudeCode, Tool: "Bash", Kind: event.KindShell, Cwd: home,
		Normalized: event.Normalized{Command: "terraform apply"}}); dec.Outcome != event.OutcomeDeny {
		t.Fatalf("junior guardrails apply: %+v", dec)
	}

	// An agent deleting the company block from CLAUDE.md gets it back.
	if err := os.WriteFile(claudeMD, []byte("# my notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	eventually("company rules re-asserted", func() bool {
		return strings.Contains(rules(), "Use Secrets Manager.") && strings.HasPrefix(rules(), "# my notes")
	})

	// Offboarding: one action in the console.
	admin.Post("/api/console/people/nd/remove", map[string]any{}, 200)
	eventually("company tools withdrawn", func() bool { return len(tools()) == 0 })
	eventually("company rules removed", func() bool { return !strings.Contains(rules(), "Secrets Manager") })
	admin.Post("/api/console/people/ad/remove", map[string]any{}, 400) // not yourself
}
