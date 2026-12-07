package copilot

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
)

func parse(t *testing.T, payload string) *event.ToolCall {
	t.Helper()
	tc, err := Parse(strings.NewReader(payload), time.Now())
	if err != nil {
		t.Fatalf("%s: %v", payload, err)
	}
	return tc
}

func TestShellCommands(t *testing.T) {
	tc := parse(t, `{"sessionId":"s1","timestamp":1765000000000,"cwd":"/repo","toolName":"bash","toolArgs":{"command":"git push --force","description":"push"}}`)
	if tc.Agent != event.AgentCopilot || tc.Kind != event.KindShell || tc.Normalized.Command != "git push --force" || tc.SessionID != "s1" || tc.Cwd != "/repo" {
		t.Fatalf("%+v", tc)
	}
	if tc.Normalized.Shell != "" {
		t.Fatalf("bash parsed as %q", tc.Normalized.Shell)
	}
	ps := parse(t, `{"sessionId":"s1","cwd":"C:\\repo","toolName":"powershell","toolArgs":{"command":"Remove-Item -Recurse x"}}`)
	if ps.Kind != event.KindShell || ps.Normalized.Shell != "powershell" {
		t.Fatalf("%+v", ps)
	}
}

func TestArgsAsJSONString(t *testing.T) {
	tc := parse(t, `{"sessionId":"s1","cwd":"/repo","toolName":"bash","toolArgs":"{\"command\":\"rm -rf build\"}"}`)
	if tc.Normalized.Command != "rm -rf build" || !json.Valid(tc.Input) || tc.Input[0] != '{' {
		t.Fatalf("%+v %s", tc, tc.Input)
	}
}

func TestFileTools(t *testing.T) {
	for _, c := range []struct {
		payload string
		kind    event.Kind
		paths   []string
	}{
		{`{"toolName":"view","cwd":"/repo","toolArgs":{"path":"/repo/.env"}}`, event.KindFileRead, []string{"/repo/.env"}},
		{`{"toolName":"create","cwd":"/repo","toolArgs":{"path":"/repo/a.go","file_text":"x"}}`, event.KindFileWrite, []string{"/repo/a.go"}},
		{`{"toolName":"edit","cwd":"/repo","toolArgs":{"path":"/repo/a.go","old_str":"a","new_str":"b"}}`, event.KindFileWrite, []string{"/repo/a.go"}},
		{`{"toolName":"str_replace_editor","cwd":"/repo","toolArgs":{"command":"str_replace","path":"/repo/b.go"}}`, event.KindFileWrite, []string{"/repo/b.go"}},
		{`{"toolName":"grep","cwd":"/repo","toolArgs":{"pattern":"KEY","glob":"*.env"}}`, event.KindFileRead, []string{"/repo", "/repo/*.env"}},
		{`{"toolName":"glob","cwd":"/repo","toolArgs":{"pattern":"**/*.pem"}}`, event.KindFileRead, []string{"/repo", "/repo/**/*.pem"}},
		{`{"toolName":"apply_patch","cwd":"/repo","toolArgs":{"input":"*** Begin Patch\n*** Update File: src/a.go\n@@\n-x\n+y\n*** Add File: ~/.bashrc\n+evil\n*** End Patch"}}`,
			event.KindFileWrite, []string{"src/a.go", "~/.bashrc"}},
	} {
		tc := parse(t, c.payload)
		if tc.Kind != c.kind || strings.Join(tc.Normalized.Paths, ",") != strings.Join(c.paths, ",") {
			t.Errorf("%s: kind %s paths %v", c.payload, tc.Kind, tc.Normalized.Paths)
		}
	}
}

func TestUnreadableTargetEscalates(t *testing.T) {
	// A write whose path Owlid cannot read must not pass as a plain write.
	tc := parse(t, `{"toolName":"create","cwd":"/repo","toolArgs":{"filename":"x"}}`)
	if tc.Kind != event.KindOther {
		t.Fatalf("kind %s", tc.Kind)
	}
	if tc := parse(t, `{"toolName":"bash","cwd":"/repo","toolArgs":{}}`); tc.Kind != event.KindOther {
		t.Fatalf("empty command kind %s", tc.Kind)
	}
}

func TestWebAndMCPAndUnknown(t *testing.T) {
	if tc := parse(t, `{"toolName":"web_fetch","toolArgs":{"url":"https://x.example"}}`); tc.Kind != event.KindWeb || tc.Normalized.URLs[0] != "https://x.example" {
		t.Fatalf("%+v", tc)
	}
	for name, want := range map[string]string{
		"github/create_issue":   "mcp__github__create_issue",
		"github-create_issue":   "mcp__github__create_issue",
		"owlid-files__read":     "mcp__owlid__files__read",
		"mcp__deepwiki__ask_it": "mcp__deepwiki__ask_it",
	} {
		tc := parse(t, `{"toolName":"`+name+`","toolArgs":{}}`)
		if tc.Kind != event.KindMCP || tc.Tool != want {
			t.Errorf("%s: %s %s", name, tc.Kind, tc.Tool)
		}
	}
	if tc := parse(t, `{"toolName":"mystery","toolArgs":{"path":"/etc/hosts"}}`); tc.Kind != event.KindFileWrite {
		t.Fatalf("unknown tool naming a path: %s", tc.Kind)
	}
	if tc := parse(t, `{"toolName":"mystery","toolArgs":{}}`); tc.Kind != event.KindOther {
		t.Fatalf("unknown tool: %s", tc.Kind)
	}
}

func TestVSCodeCompatiblePayload(t *testing.T) {
	tc := parse(t, `{"hook_event_name":"PreToolUse","session_id":"s2","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"ls"}}`)
	if tc.Kind != event.KindShell || tc.Normalized.Command != "ls" || tc.SessionID != "s2" {
		t.Fatalf("%+v", tc)
	}
}

func TestNotGated(t *testing.T) {
	for _, p := range []string{`{"toolName":"ask_user","toolArgs":{}}`, `{"toolName":"update_todo"}`, `{"sessionId":"s"}`} {
		if _, err := Parse(strings.NewReader(p), time.Now()); !errors.Is(err, ErrNotGated) {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestRender(t *testing.T) {
	var b bytes.Buffer
	if err := Render(&b, nil, nil); err != nil || b.Len() != 0 {
		t.Fatalf("no decision must print nothing: %q", b.String())
	}
	for outcome, want := range map[event.Outcome]string{
		event.OutcomeAllow: "allow", event.OutcomeDeny: "deny", event.OutcomePark: "deny", event.OutcomeAsk: "ask",
	} {
		b.Reset()
		if err := Render(&b, nil, &event.Decision{Outcome: outcome, Reason: "why"}); err != nil {
			t.Fatal(err)
		}
		var out map[string]string
		if err := json.Unmarshal(b.Bytes(), &out); err != nil || out["permissionDecision"] != want || out["permissionDecisionReason"] != "why" {
			t.Errorf("%s: %s", outcome, b.String())
		}
		if strings.Count(strings.TrimSpace(b.String()), "\n") != 0 {
			t.Errorf("one JSON object on one line expected: %q", b.String())
		}
	}
}
