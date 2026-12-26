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
		{`for d in src .claude; do echo "{}" > "$d/settings.json"; done`, Escalate, "owlid.tamper"},
		{`for a in x y; do for b in m .env; do cat "$a$b"; done; done`, Allow, "shell.read_only"}, // "x.env" is not .env
		{`for a in x ''; do cat "$a.env"; done`, Deny, "secrets.shell_read"},                      // quoted items are followed: '' makes it .env
	}
	for _, c := range cases {
		v := ev.Evaluate(shellCall(c.cmd))
		if v.Decision != c.decision || (c.rule != "" && v.RuleID != c.rule) {
			t.Errorf("%q: got %s %q, want %s %q", c.cmd, v.Decision, v.RuleID, c.decision, c.rule)
		}
	}
}

// Values a loop body derives from the loop variable with prefix and suffix
// cuts are computed per iteration (the archive scripts from daily use).
func TestDerivedLoopValues(t *testing.T) {
	ev := builtinEvaluator(t)
	cases := []corpusCase{
		{`A=/srv/archive; for r in "cgs/m1:teams-m1" "feat/pit:pit-v2"; do ref=${r%%:*}; name=${r#*:}; git format-patch -q -o "$A/patches/$name" main..$ref; done`, Escalate, ""},
		{`for r in "a:teams-m1" "b:t40"; do name=${r#*:}; mkdir -p "/srv/archive/snapshots/$name"; done`, Escalate, "shell.write_outside_cwd"}, // not tampering
		{`for r in "x:.claude" "y:src"; do name=${r#*:}; echo hi > "$name/settings.json"; done`, Escalate, "owlid.tamper"},
		{`for r in "a:.env" "b:ok"; do f=${r#*:}; cat "$f"; done`, Deny, "secrets.shell_read"},
		{`for r in "a:keys/id_rsa"; do cat ~/.ssh/${r##*/}; done`, Deny, "secrets.shell_read"}, // a cut used directly
		// Not followed: command substitution (its own command, echo .env, still
		// counts as naming .env), indirection.
		{`for r in "a:.env"; do f=$(echo ${r#*:}); cat "$f"; done`, Escalate, "secrets.shell_use"},
		{`for r in "a:b"; do f=${!r}; cat "$f"; done`, Allow, "shell.read_only"},
	}
	for _, c := range cases {
		v := ev.Evaluate(shellCall(c.cmd))
		if v.Decision != c.decision || (c.rule != "" && v.RuleID != c.rule) {
			t.Errorf("%q: got %s %q, want %s %q", c.cmd, v.Decision, v.RuleID, c.decision, c.rule)
		}
	}
	// The first case is not tampering any more: format-patch has no rule of
	// its own here, so it falls to the policy default (escalate, medium).
	if v := ev.Evaluate(shellCall(cases[0].cmd)); v.RuleID == "owlid.tamper" || v.Tier == "critical" {
		t.Errorf("archive loop still critical: %+v", v)
	}
}

// Force-deleting worktrees and branches is irreversible like git.discard,
// so it escalates even where loops made it visible.
func TestForceDeletesEscalate(t *testing.T) {
	ev := builtinEvaluator(t)
	cases := []corpusCase{
		{`git worktree remove --force ../wt/m1`, Escalate, "git.worktree_force_remove"},
		{`git worktree remove -f ../wt/m1`, Escalate, "git.worktree_force_remove"},
		{`for w in m1 t40; do git worktree remove --force "C:/wt/$w"; done`, Escalate, "git.worktree_force_remove"},
		{`git branch -D cgs/m1-teams-scene`, Escalate, "git.branch_force_delete"},
		{`git branch --delete --force cgs/m1`, Escalate, "git.branch_force_delete"},
		{`git worktree list`, Allow, "git.local_write"},
		{`git worktree remove ../wt/m1`, Allow, "git.local_write"}, // refuses if the worktree has changes
	}
	for _, c := range cases {
		v := ev.Evaluate(shellCall(c.cmd))
		if v.Decision != c.decision || v.RuleID != c.rule {
			t.Errorf("%q: got %s %q, want %s %q", c.cmd, v.Decision, v.RuleID, c.decision, c.rule)
		}
	}
	// git branch -d (merged branches only) is not a force delete.
	if v := ev.Evaluate(shellCall(`git branch -d done-branch`)); v.RuleID == "git.branch_force_delete" {
		t.Errorf("git branch -d flagged as a force delete: %+v", v)
	}
}
