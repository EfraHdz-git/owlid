package notify

import (
	"strings"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/policy"
)

func TestPlainWords(t *testing.T) {
	curl := event.ToolCall{Agent: event.AgentClaudeCode, Tool: "Bash", Kind: event.KindShell, Cwd: "/w/TradeLab",
		Normalized: event.Normalized{Command: `B=https://x.example; curl -s $B/app | grep -o nav | sort -u`}}
	if got := Action(curl); got != "Runs curl, grep and sort; writes no files" {
		t.Errorf("action: %q", got)
	}
	if got := Purpose(curl); got != Action(curl) {
		t.Errorf("purpose without intent should be Owlid's summary: %q", got)
	}
	curl.SetIntent("Check the deployed app\nserves the new nav")
	if got := Purpose(curl); got != "Check the deployed app serves the new nav" {
		t.Errorf("intent: %q", got)
	}
	if got := Action(event.ToolCall{Kind: event.KindShell, Normalized: event.Normalized{Command: "git diff > out.patch"}}); !strings.Contains(got, "writes out.patch") {
		t.Errorf("writes: %q", got)
	}

	r := approval.Request{ID: "r1", ToolCall: curl, Hit: policy.Hit{RuleID: "owlid.tamper", Message: "Needs you.", Tier: event.TierCritical}}
	line := DescribeLine(r, "laptop")
	if !strings.HasPrefix(line, "Claude Code on laptop (TradeLab): Check the deployed app serves the new nav. Why: Needs you (critical risk).") ||
		!strings.Contains(line, "Rule owlid.tamper") {
		t.Errorf("line: %q", line)
	}
	full := Describe(r, "laptop")
	if !strings.Contains(full, "The agent says: Check the deployed app") || !strings.Contains(full, "Owlid sees: Runs curl") {
		t.Errorf("describe: %q", full)
	}
	r.ToolCall.SetIntent("deploy with token ghp_abcdefghijklmnopqrstuvwxyz0123456789")
	if strings.Contains(DescribeLine(r, "laptop"), "ghp_abcdef") {
		t.Error("a secret in the intent was not masked")
	}
	long := strings.Repeat("x", 500)
	r.ToolCall.SetIntent(long)
	if len([]rune(r.ToolCall.Intent)) != 200 {
		t.Errorf("intent not clipped: %d", len(r.ToolCall.Intent))
	}
}

func TestPhoneLine(t *testing.T) {
	r := approval.Request{ID: "01a2b8cc", ToolCall: event.ToolCall{Agent: event.AgentClaudeCode, Tool: "Bash", Kind: event.KindShell,
		Cwd: "C:/Users/me/CleanRepos/TradeLab", Normalized: event.Normalized{Command: `cd "C:/x/studio" && /c/py.exe - <<'EOF'` + "\nprint(1)\nEOF"}},
		Hit: policy.Hit{RuleID: "secrets.shell_use", Tier: event.TierCritical,
			Message: "The command uses a secrets file (for example an SSH key or .env); a human must approve."}}
	r.ToolCall.SetIntent("Protect merge approvals and add credential read denials")
	got := PhoneLine(r, "CodetrendLap", "Open to decide: https://hub/r/01a2b8cc")
	want := "Claude Code in TradeLab wants to: Protect merge approvals and add credential read denials. " +
		"Critical risk: the command uses a secrets file (for example an SSH key or .env). Open to decide: https://hub/r/01a2b8cc"
	if got != want {
		t.Errorf("phone line:\n got %q\nwant %q", got, want)
	}
	r.ToolCall.Intent = ""
	r.ToolCall.Normalized.Command = "curl -s https://x/app | grep nav"
	if got := PhoneLine(r, "laptop", ""); !strings.Contains(got, "wants to run curl and grep; writes no files.") {
		t.Errorf("without intent: %q", got)
	}
	if strings.Contains(got, "secrets.shell_use") || strings.Contains(got, "<<'EOF'") {
		t.Errorf("jargon in the phone line: %q", got)
	}
}

func TestPhoneExplained(t *testing.T) {
	r := approval.Request{ID: "x", ToolCall: event.ToolCall{Agent: event.AgentClaudeCode, Cwd: "C:/r/TradeLab"},
		Hit: policy.Hit{Tier: event.TierCritical}}
	got := PhoneExplained(r, "laptop", "You asked it to tighten merge approvals; it is editing the rules for credential files.", "Open to decide: https://hub/r/x")
	want := "Claude Code in TradeLab needs your OK (critical risk). You asked it to tighten merge approvals; it is editing the rules for credential files. Open to decide: https://hub/r/x"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
