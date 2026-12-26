package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/event"
)

// A recursive grep limited by --include never opens a .env, so a tree that
// holds one is not a secrets read; without the filter, or with one that
// can reach it, it still is.
func TestGrepIncludeLimitsTheRecursiveRead(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "ml"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"main.go", "ml/.env", "ml/train.py"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Merge(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	ev := &Evaluator{policy: p, home: "/home/dev"}
	cases := []struct {
		cmd    string
		secret bool
	}{
		{`grep -rn "Floor" --include=*.go --include=*.ts .`, false},
		{`grep -rn "Floor" --include "*.go" .`, false},
		{`grep -rn "Floor" .`, true},
		{`grep -rn "KEY" --include=*.env .`, true},
		{`grep -rn "KEY" --include=* .`, true},
		{`grep -rn "KEY" --include="$X" .`, true},  // unknown filter: everything may be read
		{`grep -rn "KEY" --exclude=*.env .`, true}, // "*" is not assumed to skip a leading dot
		{`grep -rn "KEY" --exclude=.env .`, true},  // the flag's value names .env: flagged as before (flag values count as paths)
		{`grep -rn "KEY" --exclude=*.py --include=*.go .`, false},
		{`grep -rn "KEY" --include=*.go ml/.env`, true}, // a file named on the command line is read whatever --include says
	}
	for _, c := range cases {
		v := ev.Evaluate(&event.ToolCall{Tool: "Bash", Kind: event.KindShell, Cwd: filepath.ToSlash(root), Normalized: event.Normalized{Command: c.cmd}})
		got := v.Decision != Allow
		if got != c.secret {
			t.Errorf("%q: got %s %q, want secret=%v", c.cmd, v.Decision, v.RuleID, c.secret)
		}
	}
}
