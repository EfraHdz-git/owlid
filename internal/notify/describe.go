package notify

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/redact"
)

// Describe renders a request for a human in plain text: what the agent
// says it is doing, why Owlid stopped it, then the exact action.
// Everything passes through Redact first: this text leaves the machine
// (data class B).
func Describe(r approval.Request, machine string) string {
	tc := r.ToolCall
	reason := r.Hit.Message
	if reason == "" {
		reason = "No rule covers this action."
	}
	says := "Owlid sees: " + Action(tc)
	if tc.Intent != "" {
		says = "The agent says: " + tc.Intent + "\nOwlid sees: " + Action(tc)
	}
	return Redact(fmt.Sprintf("%s on %s (%s)\n%s\n\nWhy it needs you: %s (%s risk)\n\nExact action (%s):\n%s\n\nRule %s, request %s",
		agentName(tc.Agent), machine, filepath.Base(tc.Cwd), says, reason, r.Hit.Tier, tc.Tool, truncate(target(tc), 400), ruleOf(r), r.ID))
}

// DescribeLine is Describe as a single line, for channels such as WhatsApp
// templates that reject line breaks. The agent's purpose comes first; the
// action is cut short (the review link shows it in full).
func DescribeLine(r approval.Request, machine string) string {
	tc := r.ToolCall
	reason := r.Hit.Message
	if reason == "" {
		reason = "No rule covers this action."
	}
	return Redact(fmt.Sprintf("%s on %s (%s): %s. Why: %s (%s risk). Action: %s. Rule %s, request %s",
		agentName(tc.Agent), machine, filepath.Base(tc.Cwd), strings.TrimSuffix(Purpose(tc), "."), strings.TrimSuffix(reason, "."),
		r.Hit.Tier, truncate(strings.Join(strings.Fields(target(tc)), " "), 120), ruleOf(r), r.ID))
}

func ruleOf(r approval.Request) string {
	if r.Hit.RuleID == "" {
		return "policy default"
	}
	return r.Hit.RuleID
}

func target(tc event.ToolCall) string {
	what := tc.Normalized.Command
	if what == "" {
		what = strings.Join(append(append([]string{}, tc.Normalized.Paths...), tc.Normalized.URLs...), " ")
	}
	if what == "" {
		what = "(no target)"
	}
	return what
}

var agentNames = map[event.Agent]string{event.AgentClaudeCode: "Claude Code", event.AgentCodex: "Codex", event.AgentCursor: "Cursor",
	event.AgentAntigravity: "Antigravity", event.AgentCopilot: "GitHub Copilot", event.AgentService: "An autonomous agent"}

func agentName(a event.Agent) string {
	if n, ok := agentNames[a]; ok {
		return n
	}
	return string(a)
}

// Redact masks credentials that commonly appear in commands.
func Redact(s string) string { return redact.String(s) }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
