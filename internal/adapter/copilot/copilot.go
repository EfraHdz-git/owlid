// Package copilot translates GitHub Copilot preToolUse hooks (Copilot CLI,
// VS Code agent mode and the Copilot app, which share one harness) to
// Owlid's canonical events and back.
//
// Contract (docs.github.com/en/copilot/reference/hooks-reference and
// code.visualstudio.com/docs/agent-customization/hooks, read 2026-12-07):
//   - Config: {"version": 1, "hooks": {"preToolUse": [{"type": "command",
//     "bash", "powershell", "timeoutSec"}]}} in ~/.copilot/hooks/*.json
//     ($COPILOT_HOME/hooks), .github/hooks/*.json, or the machine-wide policy
//     folder (policy.d), which disableAllHooks does not switch off.
//   - stdin (camelCase event): {sessionId, timestamp (ms), cwd, toolName,
//     toolArgs}; toolArgs is untyped (an object, or a JSON string).
//   - stdout: one JSON object {permissionDecision: allow|deny|ask,
//     permissionDecisionReason}; empty output means Copilot's own flow.
//   - Exit 2 and other non-zero exits deny (fail closed); a timeout runs the
//     tool through Copilot's own flow (fail open), so the hook's timeout must
//     cover the daemon's whole hold.
//   - Tool names: bash, powershell, view, create, edit, glob, grep, web_fetch,
//     task, ask_user; aliases str_replace_editor, apply_patch, rg, web_search,
//     update_todo. Argument names are not documented, so they are read
//     defensively (argx), and a call whose target cannot be read escalates.
//   - "ask" is denied in Copilot CLI autopilot and in the cloud agent, and its
//     effect in VS Code is not documented. As with Cursor and Antigravity,
//     escalations are therefore parked (deny plus `owlid approve`), never sent
//     as "ask" (event.ToolCall.NativePrompt).
package copilot

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/adapter/argx"
	"github.com/EfraHdz-git/owlid/internal/event"
)

// HookEvent is the event Owlid registers for (the camelCase form, whose
// payload carries Copilot's own tool names).
const HookEvent = "preToolUse"

// ErrNotGated means the payload is not a tool call this adapter gates.
var ErrNotGated = errors.New("not a gated Copilot tool call")

type hookInput struct {
	SessionID string          `json:"sessionId"`
	Cwd       string          `json:"cwd"`
	ToolName  string          `json:"toolName"`
	ToolArgs  json.RawMessage `json:"toolArgs"`
	// The VS Code-compatible (PascalCase) payload, accepted as well.
	SessionID2 string          `json:"session_id"`
	ToolName2  string          `json:"tool_name"`
	ToolInput  json.RawMessage `json:"tool_input"`
}

// notGated are tools with no effect outside the agent's own state: Owlid
// stays silent and Copilot proceeds. ask_user is Copilot asking its own
// user, which it shows at the terminal.
var notGated = map[string]bool{"ask_user": true, "update_todo": true, "report_intent": true, "AskUserQuestion": true, "TodoWrite": true}

// Parse reads a Copilot hook payload and returns the canonical tool call.
func Parse(r io.Reader, now time.Time) (*event.ToolCall, error) {
	var in hookInput
	if err := json.NewDecoder(r).Decode(&in); err != nil {
		return nil, fmt.Errorf("decode hook input: %w", err)
	}
	name, raw, session := in.ToolName, in.ToolArgs, in.SessionID
	if name == "" {
		name, raw, session = in.ToolName2, in.ToolInput, in.SessionID2
	}
	if name == "" || notGated[name] {
		return nil, ErrNotGated
	}
	raw = objectArgs(raw)
	var args map[string]any
	_ = json.Unmarshal(raw, &args)
	tc := &event.ToolCall{
		ID: event.NewID(now), Time: now.UTC(), Agent: event.AgentCopilot, SessionID: session,
		Cwd: in.Cwd, Tool: name, Presence: event.PresenceUnknown, Input: raw,
	}
	tc.SetIntent(argx.First(args, "description", "intent"))
	switch tool := strings.ToLower(name); {
	case tool == "bash" || tool == "powershell":
		tc.Kind, tc.Normalized.Command = event.KindShell, argx.First(args, argx.CommandKeys...)
		if tool == "powershell" {
			tc.Normalized.Shell = "powershell"
		}
	case tool == "apply_patch":
		tc.Kind = event.KindFileWrite
		tc.Normalized.Paths = patchPaths(argx.First(args, "input", "patch", "diff", "content"))
		tc.Normalized.Paths = append(tc.Normalized.Paths, argx.Strings(args, argx.PathKeys...)...)
	case writeTools[tool]:
		tc.Kind, tc.Normalized.Paths = event.KindFileWrite, argx.Strings(args, argx.PathKeys...)
	case tool == "view" || tool == "read":
		tc.Kind, tc.Normalized.Paths = event.KindFileRead, argx.Strings(args, argx.PathKeys...)
	case tool == "glob" || tool == "grep" || tool == "rg":
		tc.Kind, tc.Normalized.Paths = event.KindFileRead, argx.Strings(args, argx.PathKeys...)
		if len(tc.Normalized.Paths) == 0 && tc.Cwd != "" {
			tc.Normalized.Paths = []string{tc.Cwd} // searches default to the working directory
		}
		// A glob filter names the files whose contents are read: checked as a
		// path pattern under the search root (as for Claude Code's Grep).
		g := argx.First(args, "glob", "include")
		if tool == "glob" && g == "" {
			g = argx.First(args, "pattern")
		}
		if g != "" && len(tc.Normalized.Paths) > 0 {
			tc.Normalized.Paths = append(tc.Normalized.Paths, strings.TrimSuffix(tc.Normalized.Paths[0], "/")+"/"+g)
		}
	case tool == "web_fetch" || tool == "web_search" || tool == "webfetch" || tool == "websearch":
		tc.Kind = event.KindWeb
		if u := argx.First(args, "url", "uri"); u != "" {
			tc.Normalized.URLs = []string{u}
		}
	case tool == "task" || tool == "agent":
		tc.Kind = event.KindSpawnAgent
	default:
		if server, rest, ok := mcpName(name); ok {
			tc.Kind, tc.Tool = event.KindMCP, "mcp__"+server+"__"+rest
			break
		}
		tc.Normalized.Paths = argx.Strings(args, argx.PathKeys...)
		if len(tc.Normalized.Paths) > 0 {
			tc.Kind = event.KindFileWrite // an unknown tool naming a path: the strictest reading
		} else {
			tc.Kind = event.KindOther // the policy's default (escalate) decides
		}
	}
	argx.Unresolved(tc)
	return tc, nil
}

var writeTools = map[string]bool{
	"create": true, "edit": true, "str_replace_editor": true, "str_replace": true, "write": true,
	"insert": true, "multiedit": true, "delete": true,
}

// objectArgs returns toolArgs as a JSON object: Copilot may send the
// arguments as a JSON string holding the object.
func objectArgs(raw json.RawMessage) json.RawMessage {
	var s string
	if json.Unmarshal(raw, &s) == nil && strings.HasPrefix(strings.TrimSpace(s), "{") {
		return json.RawMessage(s)
	}
	return raw
}

// mcpName splits an MCP tool name. Copilot names them "server/tool" or
// "server-tool"; its own tools use neither separator.
func mcpName(name string) (server, tool string, ok bool) {
	if strings.HasPrefix(name, "mcp__") {
		parts := strings.SplitN(strings.TrimPrefix(name, "mcp__"), "__", 2)
		if len(parts) == 2 {
			return parts[0], parts[1], true
		}
	}
	i := strings.IndexAny(name, "/-")
	if i <= 0 || i == len(name)-1 {
		return "", "", false
	}
	return name[:i], name[i+1:], true
}

var patchFile = regexp.MustCompile(`(?m)^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$`)

// patchPaths lists the files an apply_patch body changes.
func patchPaths(patch string) []string {
	var out []string
	for _, m := range patchFile.FindAllStringSubmatch(patch, -1) {
		for _, p := range m[1:] {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

type hookOutput struct {
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

// Render writes the decision. No decision (the daemon is down and no
// critical rule applies) writes nothing, which leaves the call to Copilot's
// own permission flow, as without Owlid.
func Render(w io.Writer, _ *event.ToolCall, d *event.Decision) error {
	if d == nil {
		return nil
	}
	out := hookOutput{PermissionDecision: "deny", PermissionDecisionReason: d.Reason}
	switch d.Outcome {
	case event.OutcomeAllow:
		out.PermissionDecision = "allow"
	case event.OutcomeAsk:
		out.PermissionDecision = "ask" // only offline; denied where Copilot cannot ask
	}
	return json.NewEncoder(w).Encode(out)
}
