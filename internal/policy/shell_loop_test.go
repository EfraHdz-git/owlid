package policy

import "testing"

// A for loop over plain words is analyzed once per iteration, with each
// value: harmless loops are not mistaken for tampering, and a listed value
// that names a protected file is found (in v1.0.4 the loop hid it).
func TestForLoopValuesAreFollowed(t *testing.T) {
	ev := builtinEvaluator(t)
	cases := []corpusCase{
		// The false alarm: worktree names in a loop. Arguments keep their
		// positions (one command per iteration), so git's subcommand is seen.
		{`for w in m1 t40 t42; do git -C "C:/work/tradingfloor/$w" status --short | wc -l; done`, Allow, "git.read"},
		{`for f in a.txt b.txt; do cat "$f"; done`, Allow, "shell.read_only"},
		// A listed value that names a protected file.
		{`for f in notes.txt .env; do cat "$f"; done`, Deny, "secrets.shell_read"},
		{`for k in id_rsa id_ed25519; do cat ~/.ssh/$k; done`, Deny, "secrets.shell_read"},
		{`for d in src .claude; do cat "$d/settings.json"; done`, Escalate, "owlid.tamper"},
		{`for a in x y; do for b in m .env; do cat "$a$b"; done; done`, Allow, "shell.read_only"}, // "x.env" is not .env
		{`for a in x ''; do cat "$a.env"; done`, Escalate, ""},                                    // a quoted item: not followed
	}
	for _, c := range cases {
		v := ev.Evaluate(shellCall(c.cmd))
		if v.Decision != c.decision || (c.rule != "" && v.RuleID != c.rule) {
			t.Errorf("%q: got %s %q, want %s %q", c.cmd, v.Decision, v.RuleID, c.decision, c.rule)
		}
	}
}
