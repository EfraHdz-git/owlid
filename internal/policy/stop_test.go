package policy

import (
	"os"
	"runtime"
	"strconv"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/event"
)

func pwshCall(cmd string) *event.ToolCall {
	return &event.ToolCall{Tool: "PowerShell", Kind: event.KindShell, Cwd: "/repo", Normalized: event.Normalized{Command: cmd, Shell: "powershell"}}
}

// Stopping Owlid's daemon from PowerShell: by -Name, through the pipeline,
// or through a variable, is caught like pkill owlid; other processes are not.
func TestStoppingOwlidFromPowerShell(t *testing.T) {
	ev := builtinEvaluator(t)
	for cmd, stop := range map[string]bool{
		`Stop-Process -Name owlid`:                                 true,
		`Stop-Process -Name owlid -Force`:                          true,
		`Get-Process owlid | Stop-Process`:                         true,
		`Stop-Process -InputObject $p`:                             true, // unknown target
		`spps -Name owlid`:                                         true,
		`Stop-Process -Name chrome`:                                false,
		`Get-FileHash -LiteralPath core.mjs`:                       false,
		`foreach ($n in 'a','b') { Get-FileHash -LiteralPath $n }`: false,
	} {
		v := ev.Evaluate(pwshCall(cmd))
		got := v.Decision != Allow && (v.RuleID == "owlid.stop" || v.RuleID == "owlid.stop_pid" || v.RuleID == "owlid.tamper")
		if got != stop {
			t.Errorf("%q: got %s %q, want stopped=%v", cmd, v.Decision, v.RuleID, stop)
		}
	}
}

// A process number is looked up when the command arrives: the rule names
// the program behind it. This test's own process is the target.
func TestStoppingByProcessNumber(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("process lookup is not available here")
	}
	f, err := Parse([]byte(`version: 1
rules:
  - id: stop.self
    tier: critical
    decision: escalate
    match:
      command: { program: ["kill", "taskkill", "Stop-Process"], pid_names_any: ["policy.test*"] }
`), "test")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Merge(Builtin(), f)
	if err != nil {
		t.Fatal(err)
	}
	ev := &Evaluator{policy: p, home: "/home/dev", caseInsensitive: runtime.GOOS == "windows"}
	self := strconv.Itoa(os.Getpid())
	for _, cmd := range []string{"kill " + self, "kill -9 " + self, "taskkill /PID " + self + " /F"} {
		if v := ev.Evaluate(shellCall(cmd)); v.RuleID != "stop.self" {
			t.Errorf("%q: got %s %q", cmd, v.Decision, v.RuleID)
		}
	}
	if v := ev.Evaluate(pwshCall("Stop-Process -Id " + self)); v.RuleID != "stop.self" {
		t.Errorf("Stop-Process -Id: got %s %q", v.Decision, v.RuleID)
	}
	if v := ev.Evaluate(shellCall("kill 4000000000")); v.RuleID == "stop.self" { // no such process
		t.Errorf("a process that does not run matched: %+v", v)
	}
	// The built-in rule leaves processes that are not Owlid alone.
	if v := builtinEvaluator(t).Evaluate(shellCall("kill " + self)); v.RuleID == "owlid.stop_pid" {
		t.Errorf("a process that is not Owlid matched owlid.stop_pid: %+v", v)
	}
}
