package policy_test

import (
	"testing"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/policy"
)

// Agents cannot read Owlid's device token, stop its daemon or rewire their
// own MCP servers without a person, under every profile.
func TestOwlidSelfProtection(t *testing.T) {
	cases := []struct {
		call event.ToolCall
		rule string
	}{
		{event.ToolCall{Tool: "Read", Kind: event.KindFileRead, Normalized: event.Normalized{Paths: []string{"~/.owlid/hub.json"}}}, "owlid.credentials"},
		{event.ToolCall{Tool: "Read", Kind: event.KindFileRead, Normalized: event.Normalized{Paths: []string{"/home/dev/.owlid/hub.json"}}}, "owlid.credentials"},
		{event.ToolCall{Tool: "Bash", Kind: event.KindShell, Normalized: event.Normalized{Command: "pkill -f owlid"}}, "owlid.stop"},
		{event.ToolCall{Tool: "Bash", Kind: event.KindShell, Normalized: event.Normalized{Command: "Stop-Process -Name owlid -Force"}}, "owlid.stop"},
		{event.ToolCall{Tool: "Bash", Kind: event.KindShell, Normalized: event.Normalized{Command: "codex mcp remove owlid"}}, "owlid.agent_mcp"},
	}
	for _, prof := range []string{"junior", "senior", "staff", "admin"} {
		f, err := policy.Profile(prof)
		if err != nil {
			t.Fatal(err)
		}
		p, err := policy.Merge(policy.Builtin(), f)
		if err != nil {
			t.Fatal(err)
		}
		ev := policy.NewEvaluator(p)
		for _, c := range cases {
			c.call.Cwd = "/home/dev/project"
			hit := ev.Evaluate(&c.call)
			if hit.Decision == policy.Allow || hit.Tier != event.TierCritical {
				t.Errorf("%s: %s %v: got %s %s (rule %s), want critical %s", prof, c.call.Tool, c.call.Normalized, hit.Decision, hit.Tier, hit.RuleID, c.rule)
			}
		}
	}
}
