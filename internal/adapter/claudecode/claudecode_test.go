package claudecode

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
)

var now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func parse(t *testing.T, payload string) *event.ToolCall {
	t.Helper()
	tc, err := Parse(strings.NewReader(payload), now)
	if err != nil {
		t.Fatal(err)
	}
	return tc
}

func TestParseKindsAndNormalization(t *testing.T) {
	cases := []struct {
		payload string
		kind    event.Kind
		check   func(event.Normalized) bool
	}{
		{`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":"/r","tool_input":{"command":"ls; git push -f"}}`,
			event.KindShell, func(n event.Normalized) bool { return n.Command == "ls; git push -f" }},
		{`{"hook_event_name":"PreToolUse","tool_name":"PowerShell","tool_input":{"command":"Get-ChildItem"}}`,
			event.KindShell, func(n event.Normalized) bool { return n.Command == "Get-ChildItem" }},
		{`{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":"/r/a.go","old_string":"x","new_string":"y"}}`,
			event.KindFileWrite, func(n event.Normalized) bool { return len(n.Paths) == 1 && n.Paths[0] == "/r/a.go" }},
		{`{"hook_event_name":"PreToolUse","tool_name":"NotebookEdit","tool_input":{"notebook_path":"/r/n.ipynb"}}`,
			event.KindFileWrite, func(n event.Normalized) bool { return n.Paths[0] == "/r/n.ipynb" }},
		{`{"hook_event_name":"PreToolUse","tool_name":"Grep","cwd":"/r","tool_input":{"pattern":"TODO"}}`,
			event.KindFileRead, func(n event.Normalized) bool { return n.Paths[0] == "/r" }},
		{`{"hook_event_name":"PreToolUse","tool_name":"WebFetch","tool_input":{"url":"https://x.dev"}}`,
			event.KindWeb, func(n event.Normalized) bool { return n.URLs[0] == "https://x.dev" }},
		{`{"hook_event_name":"PreToolUse","tool_name":"Agent","tool_input":{"prompt":"go"}}`,
			event.KindSpawnAgent, nil},
		{`{"hook_event_name":"PreToolUse","tool_name":"AskUserQuestion","tool_input":{}}`,
			event.KindQuestion, nil},
		{`{"hook_event_name":"PreToolUse","tool_name":"mcp__github__create_pr","tool_input":{}}`,
			event.KindMCP, nil},
		{`{"hook_event_name":"PreToolUse","tool_name":"TodoWrite","tool_input":"not-an-object"}`,
			event.KindOther, nil},
	}
	for _, c := range cases {
		tc := parse(t, c.payload)
		if tc.Kind != c.kind || (c.check != nil && !c.check(tc.Normalized)) {
			t.Errorf("%s: kind=%s normalized=%+v", c.payload, tc.Kind, tc.Normalized)
		}
		if tc.Agent != event.AgentClaudeCode || tc.ID == "" || len(tc.Input) == 0 {
			t.Errorf("%s: missing identity fields: %+v", c.payload, tc)
		}
	}
}

func TestParseRejects(t *testing.T) {
	if _, err := Parse(strings.NewReader(`{"hook_event_name":"Stop"}`), now); !errors.Is(err, ErrNotGated) {
		t.Errorf("Stop event: err=%v", err)
	}
	if _, err := Parse(strings.NewReader(`not json`), now); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := Parse(strings.NewReader(`{"hook_event_name":"PreToolUse"}`), now); err == nil {
		t.Error("missing tool_name accepted")
	}
}

func TestRender(t *testing.T) {
	cases := map[event.Outcome]string{
		event.OutcomeAllow:     "allow",
		event.OutcomeAsk:       "ask",
		event.OutcomeDeny:      "deny",
		event.OutcomePark:      "deny",
		event.Outcome("bogus"): "deny",
	}
	for outcome, want := range cases {
		var b bytes.Buffer
		if err := Render(&b, nil, &event.Decision{Outcome: outcome, Reason: "because"}); err != nil {
			t.Fatal(err)
		}
		var out hookOutput
		if err := json.Unmarshal(b.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		h := out.HookSpecificOutput
		if h.HookEventName != "PreToolUse" || h.PermissionDecision != want || h.PermissionDecisionReason != "because" {
			t.Errorf("%s: got %+v", outcome, h)
		}
	}
	var b bytes.Buffer
	if err := Render(&b, nil, nil); err != nil || b.Len() != 0 {
		t.Errorf("nil decision must write nothing, got %q", b.String())
	}
}

// AskUserQuestion: the questions are read, and answers go back in
// updatedInput with the original questions (Claude Code's documented way).
func TestQuestionAnsweredThroughUpdatedInput(t *testing.T) {
	in := `{"session_id":"s","cwd":"/r","hook_event_name":"PreToolUse","tool_name":"AskUserQuestion",
	"tool_input":{"questions":[{"question":"Which framework?","header":"Framework","multiSelect":false,
	"options":[{"label":"React","description":"Component library"},{"label":"Vue","description":"Progressive"}]}]}}`
	tc, err := Parse(strings.NewReader(in), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	qs := tc.Normalized.Questions
	if tc.Kind != event.KindQuestion || len(qs) != 1 || qs[0].Question != "Which framework?" || strings.Join(qs[0].Options, ",") != "React,Vue" {
		t.Fatalf("questions: %+v", qs)
	}
	var b bytes.Buffer
	_ = Render(&b, tc, &event.Decision{Outcome: event.OutcomeAllow, Answers: map[string]string{"Which framework?": "React"}})
	var out struct {
		HookSpecificOutput struct {
			PermissionDecision string `json:"permissionDecision"`
			UpdatedInput       struct {
				Questions []any             `json:"questions"`
				Answers   map[string]string `json:"answers"`
			} `json:"updatedInput"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(b.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	h := out.HookSpecificOutput
	if h.PermissionDecision != "allow" || h.UpdatedInput.Answers["Which framework?"] != "React" || len(h.UpdatedInput.Questions) != 1 {
		t.Fatalf("output: %s", b.String())
	}
}

// Claude Code describes each shell command ("description"): it becomes the
// call's intent, shown to approvers as the agent's own words.
func TestParseKeepsTheAgentsDescription(t *testing.T) {
	in := `{"session_id":"s","cwd":"/w","hook_event_name":"PreToolUse","tool_name":"Bash",
		"tool_input":{"command":"ls -la ~/.claude.json","description":"Locate Claude credential storage (no contents read)"}}`
	tc, err := Parse(strings.NewReader(in), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if tc.Intent != "Locate Claude credential storage (no contents read)" {
		t.Fatalf("intent: %q", tc.Intent)
	}
	if got := tc.Shareable().Intent; got != tc.Intent {
		t.Fatalf("intent lost when shared: %q", got)
	}
}
