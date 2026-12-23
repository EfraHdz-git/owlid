package agentapi

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/agents"
	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/daemon"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

const policy = `
version: 1
rules:
  - id: payments.routine
    tier: low
    decision: allow
    match: { tool: ["erp.pay_invoice"], args: { amount: { lte: 10000 } } }
  - id: payments.large
    tier: high
    decision: escalate
    message: Payments over 10,000 need finance approval.
    match: { tool: ["erp.pay_invoice"], args: { amount: { gt: 10000 } } }
`

type notifier struct {
	mu   sync.Mutex
	sent []approval.Request
}

func (n *notifier) Notify(_ context.Context, r approval.Request) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = append(n.sent, r)
	return nil
}

type fixture struct {
	d     *daemon.Daemon
	store *audit.Store
	reg   *agents.Registry
	n     *notifier
	url   string
	key   string // invoice-bot's
	api   *Server
}

func setup(t *testing.T) *fixture {
	t.Helper()
	home := t.TempDir()
	t.Setenv(paths.EnvHome, home)
	if err := os.WriteFile(paths.UserPolicy(home), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := audit.LoadOrCreateKey(filepath.Join(home, "device.key"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := audit.Open(filepath.Join(home, "audit.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	d := daemon.New(store, slog.New(slog.DiscardHandler))
	n := &notifier{}
	d.EnableApprovals(approval.NewManager(n), "test", 0, "")
	reg := agents.Open(agents.File(home))
	k, err := reg.Add(agents.Agent{ID: "invoice-bot", Owner: "maria", Process: "accounts-payable"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	api := New(ctx, d, reg, nil)
	t.Cleanup(api.Close)
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	return &fixture{d: d, store: store, reg: reg, n: n, url: srv.URL, key: k, api: api}
}

func (f *fixture) call(t *testing.T, method, path, key string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, f.url+path, &buf)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out := map[string]any{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func pay(amount float64, run string) DecideRequest {
	args, _ := json.Marshal(map[string]any{"amount": amount, "vendor": "Acme Paper"})
	return DecideRequest{Action: Action{Tool: "erp.pay_invoice", Args: args}, RunID: run, OnBehalfOf: "ap-queue"}
}

func TestKeysAreRequired(t *testing.T) {
	f := setup(t)
	if code, _ := f.call(t, "GET", "/v1/whoami", "", nil); code != http.StatusUnauthorized {
		t.Errorf("no key: %d", code)
	}
	if code, _ := f.call(t, "GET", "/v1/whoami", agents.KeyPrefix+"forged", nil); code != http.StatusUnauthorized {
		t.Errorf("forged key: %d", code)
	}
	if code, _ := f.call(t, "POST", "/mcp", "", nil); code != http.StatusUnauthorized {
		t.Errorf("mcp without a key: %d", code)
	}
	code, me := f.call(t, "GET", "/v1/whoami", f.key, nil)
	if code != http.StatusOK || me["id"] != "invoice-bot" || me["owner"] != "maria" {
		t.Errorf("whoami: %d %v", code, me)
	}
	_ = f.reg.SetDisabled("invoice-bot", true)
	if code, _ := f.call(t, "GET", "/v1/whoami", f.key, nil); code != http.StatusUnauthorized {
		t.Errorf("disabled agent: %d", code)
	}
}

func TestBusinessRuleAllowsAndAudits(t *testing.T) {
	f := setup(t)
	code, out := f.call(t, "POST", "/v1/decide", f.key, pay(950, "run-1"))
	if code != http.StatusOK || out["outcome"] != "allow" || out["rule_id"] != "payments.routine" {
		t.Fatalf("small payment: %d %v", code, out)
	}
	rows, err := f.store.Rows(context.Background(), 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("audit: %v %d", err, len(rows))
	}
	var e audit.Entry
	_ = json.Unmarshal([]byte(rows[0].Body), &e)
	p := e.ToolCall.Principal
	if p == nil || p.ID != "invoice-bot" || p.Owner != "maria" || p.Process != "accounts-payable" || p.RunID != "run-1" || p.OnBehalfOf != "ap-queue" {
		t.Fatalf("principal not audited: %+v", p)
	}
	if e.ToolCall.User != "agent:invoice-bot" || e.ToolCall.Agent != event.AgentService {
		t.Fatalf("identity: %q %q", e.ToolCall.User, e.ToolCall.Agent)
	}
}

func TestEscalationIsPendingThenAllowedOnceInTheRun(t *testing.T) {
	f := setup(t)
	_, out := f.call(t, "POST", "/v1/decide", f.key, pay(25000, "run-7"))
	id, _ := out["request_id"].(string)
	if out["outcome"] != "pending" || id == "" || len(f.n.sent) != 1 {
		t.Fatalf("large payment: %v, notified %d", out, len(f.n.sent))
	}
	if _, st := f.call(t, "GET", "/v1/requests/"+id, f.key, nil); st["state"] != "pending" {
		t.Fatalf("state before: %v", st)
	}

	other, _ := f.reg.Add(agents.Agent{ID: "other-bot", Owner: "li"})
	if code, _ := f.call(t, "GET", "/v1/requests/"+id, other, nil); code != http.StatusNotFound {
		t.Errorf("another agent polled the request: %d", code)
	}

	if err := f.d.Resolve(id, true, "finance:ana", event.SurfaceHubPage); err != nil {
		t.Fatal(err)
	}
	if _, st := f.call(t, "GET", "/v1/requests/"+id, f.key, nil); st["state"] != "approved" || st["decided_by"] != "finance:ana" {
		t.Fatalf("state after: %v", st)
	}
	if _, out := f.call(t, "POST", "/v1/decide", f.key, pay(25000, "run-8")); out["outcome"] != "pending" {
		t.Errorf("approval leaked into another run: %v", out)
	}
	if _, out := f.call(t, "POST", "/v1/decide", f.key, pay(25000, "run-7")); out["outcome"] != "allow" {
		t.Fatalf("retry in the run: %v", out)
	}
	if _, out := f.call(t, "POST", "/v1/decide", f.key, pay(25000, "run-7")); out["outcome"] != "pending" {
		t.Errorf("a grant was used twice: %v", out)
	}
}

func TestBuiltinProtectionsApplyToAgents(t *testing.T) {
	f := setup(t)
	cases := []DecideRequest{
		{Action: Action{Tool: "fs.read", Kind: event.KindFileRead, Paths: []string{"/srv/app/.env"}}},
		{Action: Action{Tool: "Bash", Kind: event.KindShell, Command: "ls && rm -rf /var/lib/data"}},
		{Action: Action{Tool: "crm.export_all"}}, // no rule covers it: never a silent allow
	}
	for _, c := range cases {
		if _, out := f.call(t, "POST", "/v1/decide", f.key, c); out["outcome"] == "allow" {
			t.Errorf("%+v allowed: %v", c.Action, out)
		}
	}
	bad := []string{`{"action":{}}`, `{"action":{"tool":"x","kind":"question"}}`, `{"action":{"tool":"x","kind":"shell"}}`, `{"action":{"tool":"x","args":[1]}}`, `{"action":{"tool":"x"},"principal":{"id":"admin"}}`}
	for _, b := range bad {
		req, _ := http.NewRequest("POST", f.url+"/v1/decide", strings.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+f.key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", b, res.StatusCode)
		}
	}
}

type bearer struct {
	key  string
	next http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.key)
	return b.next.RoundTrip(r)
}

func TestMCPOverHTTP(t *testing.T) {
	f := setup(t)
	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1"}, nil)
	tr := &mcp.StreamableClientTransport{Endpoint: f.url + "/mcp", HTTPClient: &http.Client{Transport: bearer{f.key, http.DefaultTransport}}, MaxRetries: -1}
	ctx := context.Background()
	sess, err := client.Connect(ctx, tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if _, err := sess.ListTools(ctx, nil); err != nil {
		t.Fatalf("list tools: %v", err)
	}
}

func TestPendingReasonIsForAnAgent(t *testing.T) {
	f := setup(t)
	_, out := f.call(t, "POST", "/v1/decide", f.key, pay(25000, "run-1"))
	r, _ := out["reason"].(string)
	if !strings.Contains(r, "finance approval") || !strings.Contains(r, "/v1/requests/") || strings.Contains(r, "owlid approve") {
		t.Fatalf("reason: %q", r)
	}
}

// "@owner" routes an agent's escalation to its registered owner; without
// a hub that person cannot be reached here, so the call is denied with
// the approver named.
func TestOwnerApproverResolvesToTheAgentsOwner(t *testing.T) {
	f := setup(t)
	extra := policy + "route:\n  payments.large: [\"@owner\"]\n"
	if err := os.WriteFile(paths.UserPolicy(os.Getenv(paths.EnvHome)), []byte(extra), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out := f.call(t, "POST", "/v1/decide", f.key, pay(25000, "run-1"))
	ap, _ := out["approvers"].([]any)
	if out["outcome"] != "deny" || len(ap) != 1 || ap[0] != "@person:maria" {
		t.Fatalf("got %v", out)
	}
}
