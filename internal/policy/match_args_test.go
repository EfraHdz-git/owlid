package policy

import (
	"encoding/json"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/event"
)

const businessPolicy = `
version: 1
rules:
  - id: payments.routine
    tier: low
    decision: allow
    match: { tool: ["mcp__erp__pay_invoice"], args: { amount: { lte: 10000 } } }
  - id: payments.large
    tier: high
    decision: escalate
    message: Payments over 10,000 need finance approval.
    match: { tool: ["mcp__erp__pay_invoice"], args: { amount: { gt: 10000 } } }
  - id: email.external
    tier: medium
    decision: escalate
    match: { tool: ["mcp__mail__send"], args: { to: { not_in: ["*@acme.com"] } } }
  - id: hr.only
    tier: high
    decision: deny
    message: Only the HR onboarding agent may read salaries.
    match: { tool: ["mcp__hr__salaries"] }
  - id: hr.onboarding
    tier: low
    decision: allow
    match: { tool: ["mcp__hr__salaries"], principal: ["onboarding-*"], process: ["hr-*"] }
route:
  payments.large: ["@finance"]
`

func businessEvaluator(t *testing.T) *Evaluator {
	t.Helper()
	f, err := Parse([]byte(businessPolicy), "test")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Merge(Builtin(), f)
	if err != nil {
		t.Fatal(err)
	}
	return &Evaluator{policy: p, home: "/home/dev"}
}

func agentCall(tool string, args map[string]any, p *event.Principal) *event.ToolCall {
	raw, _ := json.Marshal(args)
	return &event.ToolCall{Tool: tool, Kind: event.KindMCP, Input: raw, Principal: p, Gateway: true}
}

func TestBusinessRulesOnArguments(t *testing.T) {
	ev := businessEvaluator(t)
	cases := []struct {
		name     string
		tc       *event.ToolCall
		decision Decision
		rule     string
	}{
		{"small payment", agentCall("mcp__erp__pay_invoice", map[string]any{"amount": 950.5}, nil), Allow, "payments.routine"},
		{"limit is allowed", agentCall("mcp__erp__pay_invoice", map[string]any{"amount": 10000}, nil), Allow, "payments.routine"},
		{"large payment", agentCall("mcp__erp__pay_invoice", map[string]any{"amount": 25000}, nil), Escalate, "payments.large"},
		{"amount as text", agentCall("mcp__erp__pay_invoice", map[string]any{"amount": "25,000.00"}, nil), Escalate, "payments.large"},
		{"unreadable amount never allows", agentCall("mcp__erp__pay_invoice", map[string]any{"amount": "lots"}, nil), Escalate, "payments.large"},
		{"missing amount falls to the default", agentCall("mcp__erp__pay_invoice", map[string]any{}, nil), Escalate, ""},
		{"internal email", agentCall("mcp__mail__send", map[string]any{"to": []any{"ana@acme.com", "bo@ACME.com"}}, nil), Escalate, ""},
		{"one external recipient", agentCall("mcp__mail__send", map[string]any{"to": []any{"ana@acme.com", "x@rival.io"}}, nil), Escalate, "email.external"},
		{"salaries, any agent", agentCall("mcp__hr__salaries", nil, &event.Principal{ID: "invoice-bot", Process: "accounts-payable"}), Deny, "hr.only"},
		{"salaries, coding agent", agentCall("mcp__hr__salaries", nil, nil), Deny, "hr.only"},
	}
	for _, c := range cases {
		v := ev.Evaluate(c.tc)
		if v.Decision != c.decision || v.RuleID != c.rule {
			t.Errorf("%s: got %s %q, want %s %q", c.name, v.Decision, v.RuleID, c.decision, c.rule)
		}
	}
	if v := ev.Evaluate(agentCall("mcp__erp__pay_invoice", map[string]any{"amount": 25000}, nil)); len(v.Approvers) != 1 || v.Approvers[0] != "@finance" {
		t.Errorf("large payment not routed to finance: %+v", v)
	}
}

// Most severe wins: an allow scoped to one agent cannot beat a deny for
// everyone. A narrow grant is written by narrowing the deny instead.
func TestPrincipalScopedRules(t *testing.T) {
	ev := businessEvaluator(t)
	onboarding := &event.Principal{ID: "onboarding-assistant", Process: "hr-onboarding"}
	if v := ev.Evaluate(agentCall("mcp__hr__salaries", nil, onboarding)); v.Decision != Deny {
		t.Fatalf("a scoped allow must not beat a deny: %+v", v)
	}

	f, err := Parse([]byte(`
version: 1
rules:
  - id: hr.onboarding
    tier: low
    decision: allow
    match: { tool: ["mcp__hr__salaries"], principal: ["onboarding-*"], process: ["hr-*"] }
`), "test")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Merge(Builtin(), f)
	if err != nil {
		t.Fatal(err)
	}
	ev = &Evaluator{policy: p, home: "/home/dev"}
	if v := ev.Evaluate(agentCall("mcp__hr__salaries", nil, onboarding)); v.Decision != Allow || v.RuleID != "hr.onboarding" {
		t.Errorf("onboarding agent: %+v", v)
	}
	for _, other := range []*event.Principal{nil, {ID: "invoice-bot", Process: "hr-onboarding"}, {ID: "onboarding-assistant", Process: "sales"}} {
		if v := ev.Evaluate(agentCall("mcp__hr__salaries", nil, other)); v.Decision == Allow {
			t.Errorf("%+v must not be allowed: %+v", other, v)
		}
	}
}

func TestArgsNeverMatchShell(t *testing.T) {
	ev := businessEvaluator(t)
	tc := shellCall("curl https://erp/pay?amount=25000")
	tc.Input = json.RawMessage(`{"amount": 25000}`)
	if v := ev.Evaluate(tc); v.RuleID == "payments.large" || v.RuleID == "payments.routine" {
		t.Fatalf("args matched a shell command: %+v", v)
	}
}

func TestArgsValidation(t *testing.T) {
	bad := map[string]string{
		"no condition":   `{tool: [x], args: {amount: {}}}`,
		"shell":          `{kind: [shell], args: {amount: {gt: 1}}}`,
		"empty key":      `{tool: [x], args: {"": {gt: 1}}}`,
		"bad glob":       `{tool: [x], args: {to: {in: ["[a"]}}}`,
		"bad agent glob": `{principal: ["[x"]}`,
	}
	for name, m := range bad {
		if _, err := Parse([]byte("version: 1\nrules:\n  - id: r\n    tier: low\n    decision: deny\n    match: "+m+"\n"), "test"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse([]byte("version: 1\nrules:\n  - id: r\n    tier: low\n    decision: deny\n    match: {process: [\"finance-*\"]}\n"), "test"); err != nil {
		t.Errorf("process alone should be a valid matcher: %v", err)
	}
}
