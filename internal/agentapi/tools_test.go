package agentapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

// erpServer is a company MCP server with a read tool and a payment tool.
func erpServer(t *testing.T) string {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "erp", Version: "1"}, nil)
	reply := func(text string) mcp.ToolHandler {
		return func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil
		}
	}
	srv.AddTool(&mcp.Tool{Name: "read_balance", Description: "Read the account balance.", InputSchema: map[string]any{"type": "object"}}, reply("balance: 120,000.00"))
	srv.AddTool(&mcp.Tool{Name: "pay_invoice", Description: "Pay an invoice.", InputSchema: map[string]any{"type": "object"}}, reply("paid"))
	h := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
	t.Cleanup(h.Close)
	return h.URL
}

func withERP(t *testing.T, f *fixture) {
	t.Helper()
	pol := policy + `  - id: erp.read
    tier: low
    decision: allow
    match: { tool: ["mcp__erp__read_*"] }
`
	if err := os.WriteFile(paths.UserPolicy(os.Getenv(paths.EnvHome)), []byte(pol), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f.d.Company().Apply(ctx, gateway.CompanyCatalog{Version: 1, Servers: []gateway.CompanyServer{
		{Name: "erp", Title: "ERP", URL: erpServer(t), Allow: []string{"*"}}}})
	t.Cleanup(f.d.Company().Close)
	if l := f.d.Company().List(); len(l.Servers) != 1 || len(l.Servers[0].Tools) != 2 {
		t.Fatalf("company server not connected: %+v", l)
	}
}

func mcpTools(t *testing.T, f *fixture) []string {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1"}, nil)
	tr := &mcp.StreamableClientTransport{Endpoint: f.url + "/mcp", HTTPClient: &http.Client{Transport: bearer{f.key, http.DefaultTransport}}, MaxRetries: -1}
	sess, err := client.Connect(context.Background(), tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	res, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range res.Tools {
		if strings.HasPrefix(tl.Name, "erp__") {
			names = append(names, tl.Name)
		}
	}
	slices.Sort(names)
	return names
}

// An agent reaches no company tools until it is granted some, and then only
// those.
func TestCompanyToolsFollowGrants(t *testing.T) {
	f := setup(t)
	withERP(t, f)
	if got := mcpTools(t, f); len(got) != 0 {
		t.Fatalf("ungranted agent sees company tools: %v", got)
	}
	src := &companySource{s: f.api, id: "invoice-bot"}
	before, _ := src.Listing(context.Background())

	if err := f.reg.SetTools("invoice-bot", []string{"erp__read_*"}); err != nil {
		t.Fatal(err)
	}
	after, _ := src.Listing(context.Background())
	if after.Version == before.Version {
		t.Fatal("a grant change must change the listing version, so open sessions refresh")
	}
	f.api.Close() // drop cached gateways: a new session builds its listing again
	if got := mcpTools(t, f); strings.Join(got, ",") != "erp__read_balance" {
		t.Fatalf("granted read only, got %v", got)
	}

	// Defense in depth: a call to an ungranted tool that reaches Owlid is
	// refused and audited.
	dec, res, err := src.Call(context.Background(), nil, "erp", "pay_invoice", json.RawMessage(`{"amount": 50}`))
	if err != nil || res != nil || dec.Outcome != event.OutcomeDeny || dec.RuleID != ToolGrantRule {
		t.Fatalf("ungranted call: %+v %v %v", dec, res, err)
	}
	rows, _ := f.store.Rows(context.Background(), 1)
	var e audit.Entry
	_ = json.Unmarshal([]byte(rows[0].Body), &e)
	if e.Decision.RuleID != ToolGrantRule || e.ToolCall.Principal == nil || e.ToolCall.Principal.ID != "invoice-bot" {
		t.Fatalf("refusal not audited with the agent: %+v", e)
	}

	// A granted tool goes through policy and reaches the server.
	dec, res, err = src.Call(context.Background(), nil, "erp", "read_balance", json.RawMessage(`{}`))
	if err != nil || dec.Outcome != event.OutcomeAllow || res == nil {
		t.Fatalf("granted call: %+v %v %v", dec, res, err)
	}
}
