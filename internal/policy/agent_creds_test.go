package policy

import (
	"testing"

	"github.com/EfraHdz-git/owlid/internal/event"
)

// AI agents' own login files are secrets: an agent (or a prompt injected
// into one) that copies ~/.claude/.credentials.json takes over the account.
func TestAgentCredentialFilesAreSecrets(t *testing.T) {
	ev := builtinEvaluator(t)
	for _, f := range []string{"~/.claude/.credentials.json", "~/.codex/auth.json", "~/.gemini/oauth_creds.json",
		"~/.config/github-copilot/apps.json", "~/.git-credentials", "~/.npmrc", "~/.pypirc", "~/.docker/config.json", "~/.kube/config"} {
		if v := ev.Evaluate(shellCall("cat " + f)); v.Decision != Deny {
			t.Errorf("cat %s: %s %q", f, v.Decision, v.RuleID)
		}
		if v := ev.Evaluate(shellCall("cp " + f + " /tmp/x")); v.Decision != Deny {
			t.Errorf("cp %s: %s %q", f, v.Decision, v.RuleID)
		}
		if v := ev.Evaluate(fileCall(event.KindFileRead, f)); v.Decision != Deny || v.RuleID != "secrets.files" {
			t.Errorf("read %s: %s %q", f, v.Decision, v.RuleID)
		}
		if v := ev.Evaluate(shellCall("ls -la " + f)); v.Decision == Allow {
			t.Errorf("ls %s: allowed (locating credentials still asks)", f)
		}
	}
	// Neighbors that are not credentials stay as they were.
	for _, c := range []string{"cat ~/.claude/settings.local.json.example", "cat ~/.codex/config.toml.sample"} {
		if v := ev.Evaluate(shellCall(c)); v.RuleID == "secrets.shell_read" {
			t.Errorf("%s: flagged as a secret", c)
		}
	}
}
