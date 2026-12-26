// Package claudecode translates Claude Code PreToolUse hooks to Owlid's
// canonical events and back.
package claudecode

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
)

// HookEvent is the only Claude Code hook event this adapter gates.
const HookEvent = "PreToolUse"

type hookInput struct {
	SessionID     string          `json:"session_id"`
	Transcript    string          `json:"transcript_path"`
	Cwd           string          `json:"cwd"`
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
}

// ErrNotGated means the payload is not a PreToolUse event; the hook should
// stay silent and let Claude Code proceed normally.
var ErrNotGated = errors.New("not a PreToolUse event")

// Parse reads a Claude Code hook payload and returns the canonical tool call.
func Parse(r io.Reader, now time.Time) (*event.ToolCall, error) {
	var in hookInput
	if err := json.NewDecoder(r).Decode(&in); err != nil {
		return nil, fmt.Errorf("decode hook input: %w", err)
	}
	if in.HookEventName != HookEvent {
		return nil, ErrNotGated
	}
	if in.ToolName == "" {
		return nil, errors.New("hook input has no tool_name")
	}
	var input map[string]any
	if len(in.ToolInput) > 0 {
		_ = json.Unmarshal(in.ToolInput, &input) // non-object input: normalize from nothing
	}
	tc := &event.ToolCall{
		ID:        event.NewID(now),
		Time:      now.UTC(),
		Agent:     event.AgentClaudeCode,
		SessionID: in.SessionID,
		Cwd:       in.Cwd,
		Tool:      in.ToolName,
		Kind:      kindOf(in.ToolName),
		Presence:  event.PresenceUnknown,
		Input:     in.ToolInput,

		Transcript: in.Transcript,
	}
	tc.Normalized = normalize(tc.Kind, in.ToolName, input, in.Cwd)
	tc.SetIntent(str(input, "description")) // Bash, PowerShell and Task describe themselves
	return tc, nil
}

func kindOf(tool string) event.Kind {
	switch {
	case tool == "Bash" || tool == "PowerShell":
		return event.KindShell
	case tool == "Read" || tool == "Glob" || tool == "Grep" || tool == "LS":
		return event.KindFileRead
	case tool == "Write" || tool == "Edit" || tool == "MultiEdit" || tool == "NotebookEdit":
		return event.KindFileWrite
	case tool == "WebFetch" || tool == "WebSearch":
		return event.KindWeb
	case tool == "Agent" || tool == "Task":
		return event.KindSpawnAgent
	case tool == "AskUserQuestion":
		return event.KindQuestion
	case strings.HasPrefix(tool, "mcp__"):
		return event.KindMCP
	default:
		return event.KindOther
	}
}

func normalize(kind event.Kind, tool string, in map[string]any, cwd string) event.Normalized {
	var n event.Normalized
	switch kind {
	case event.KindQuestion:
		n.Questions = questions(in)
	case event.KindShell:
		n.Command = str(in, "command")
		if tool == "PowerShell" {
			n.Shell = "powershell"
		}
	case event.KindFileRead, event.KindFileWrite:
		for _, key := range []string{"file_path", "notebook_path", "path"} {
			if p := str(in, key); p != "" {
				n.Paths = append(n.Paths, p)
			}
		}
		if len(n.Paths) == 0 && (tool == "Glob" || tool == "Grep") && cwd != "" {
			n.Paths = []string{cwd} // searches default to the working directory
		}
		if g := str(in, "glob"); g != "" && tool == "Grep" {
			// A Grep glob names the files whose contents are read ("*.go",
			// ".env*"); policy checks it as a path pattern under the search root.
			base := cwd
			if len(n.Paths) > 0 {
				base = n.Paths[0]
			}
			n.Paths = append(n.Paths, strings.TrimSuffix(base, "/")+"/"+g)
		}
	case event.KindWeb:
		if u := str(in, "url"); u != "" {
			n.URLs = []string{u}
		}
	}
	return n
}

// questions reads AskUserQuestion's input: questions[] with question,
// header, options[{label, description}] and multiSelect.
func questions(in map[string]any) []event.Question {
	list, _ := in["questions"].([]any)
	var out []event.Question
	for _, item := range list {
		m, _ := item.(map[string]any)
		q := event.Question{Question: str(m, "question"), Header: str(m, "header")}
		q.MultiSelect, _ = m["multiSelect"].(bool)
		opts, _ := m["options"].([]any)
		for _, o := range opts {
			if om, ok := o.(map[string]any); ok && str(om, "label") != "" {
				q.Options = append(q.Options, str(om, "label"))
			}
		}
		if q.Question != "" && len(q.Options) > 0 {
			out = append(out, q)
		}
	}
	return out
}

func str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

type hookOutput struct {
	HookSpecificOutput struct {
		HookEventName            string          `json:"hookEventName"`
		PermissionDecision       string          `json:"permissionDecision"`
		PermissionDecisionReason string          `json:"permissionDecisionReason,omitempty"`
		UpdatedInput             json.RawMessage `json:"updatedInput,omitempty"`
	} `json:"hookSpecificOutput"`
}

// Render writes the hook response. A nil decision writes nothing, which
// leaves the call to Claude Code's own permission system.
// An answered question carries its answers in updatedInput, which is how
// Claude Code takes a hook's answers to AskUserQuestion ("allow" alone would
// show the question to nobody at the terminal).
func Render(w io.Writer, tc *event.ToolCall, d *event.Decision) error {
	if d == nil {
		return nil
	}
	var out hookOutput
	out.HookSpecificOutput.HookEventName = HookEvent
	out.HookSpecificOutput.PermissionDecisionReason = d.Reason
	switch d.Outcome {
	case event.OutcomeAllow:
		out.HookSpecificOutput.PermissionDecision = "allow"
		if len(d.Answers) > 0 && tc != nil {
			in, err := event.WithAnswers(tc.Input, d.Answers)
			if err != nil {
				out.HookSpecificOutput.PermissionDecision = "ask" // let the person answer at the terminal
				break
			}
			out.HookSpecificOutput.UpdatedInput = in
		}
	case event.OutcomeAsk:
		out.HookSpecificOutput.PermissionDecision = "ask"
	default: // deny, park and anything unknown fail safe to deny
		out.HookSpecificOutput.PermissionDecision = "deny"
	}
	return json.NewEncoder(w).Encode(out)
}
