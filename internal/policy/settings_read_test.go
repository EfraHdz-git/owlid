package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/event"
)

// Reading an agent's settings is not tampering; reading one that holds
// credentials asks; changing one is still critical tampering.
func TestSettingsReadsVersusChanges(t *testing.T) {
	home := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(home, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".codex/config.toml", "model = \"gpt-5\"\nmodel_reasoning_effort = \"high\"\n")
	write(".claude.json", `{"mcpServers": {"jira": {"env": {"JIRA_API_TOKEN": "abc123def456ghi789"}}}}`)
	write(".claude/settings.json", `{"hooks": {"PreToolUse": [{"command": "owlid hook claude-code"}]}}`)

	p, err := Merge(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	ev := &Evaluator{policy: p, home: filepath.ToSlash(home)}
	shell := func(cmd string) Verdict {
		return ev.Evaluate(&event.ToolCall{Tool: "Bash", Kind: event.KindShell, Cwd: filepath.ToSlash(home), Normalized: event.Normalized{Command: cmd}})
	}
	cases := []struct {
		name string
		v    Verdict
		dec  Decision
		rule string
	}{
		{"grep codex model", shell(`grep -n "^model" ~/.codex/config.toml`), Allow, ""},
		{"cat claude settings (no credentials)", shell(`cat ~/.claude/settings.json`), Allow, ""},
		{"ls claude.json (metadata only)", shell(`ls -la ~/.claude.json`), Allow, ""},
		{"cat claude.json (holds an MCP token)", shell(`cat ~/.claude.json`), Escalate, "owlid.settings_secrets_shell"},
		{"jq claude.json", shell(`jq .mcpServers ~/.claude.json`), Escalate, "owlid.settings_secrets_shell"},
		{"Read tool, claude.json", ev.Evaluate(fileCall(event.KindFileRead, filepath.ToSlash(home)+"/.claude.json")), Escalate, "owlid.settings_secrets_read"},
		{"Read tool, codex config", ev.Evaluate(fileCall(event.KindFileRead, filepath.ToSlash(home)+"/.codex/config.toml")), Allow, ""},
		{"write codex config", shell(`echo 'model = "x"' >> ~/.codex/config.toml`), Escalate, "owlid.tamper"},
		{"sed -i claude settings", shell(`sed -i 's/owlid/x/' ~/.claude/settings.json`), Escalate, "owlid.tamper"},
		{"python reads settings (not a known reader)", shell(`python3 -c "print(open('/x').read())" ~/.claude/settings.json`), Escalate, ""},
		{"cp settings elsewhere", shell(`cp ~/.claude/settings.json /tmp/s.json`), Escalate, "owlid.tamper"},
	}
	for _, c := range cases {
		if c.v.Decision != c.dec || (c.rule != "" && c.v.RuleID != c.rule) {
			t.Errorf("%s: got %s %q (tier %s), want %s %q", c.name, c.v.Decision, c.v.RuleID, c.v.Tier, c.dec, c.rule)
		}
		if c.dec == Allow && c.v.RuleID == "owlid.tamper" {
			t.Errorf("%s: a read was called tampering", c.name)
		}
	}
}
