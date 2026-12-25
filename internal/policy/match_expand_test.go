package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/event"
)

// A plain wildcard that could name a secrets file is settled on disk: a
// folder of ordinary .json files is not a secret, a credentials.json in it
// is, and anything that cannot be listed stays a possible match.
func TestWildcardsAreCheckedOnDisk(t *testing.T) {
	root := t.TempDir()
	files := filepath.Join(root, "web", "tools")
	secrets := filepath.Join(root, "keys")
	for _, d := range []string{files, secrets} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(files, "floor.json"), filepath.Join(files, "cast.json"),
		filepath.Join(secrets, "Credentials.JSON"), filepath.Join(root, ".env")} {
		if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Merge(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	cwd := filepath.ToSlash(root)
	for _, insensitive := range []bool{false, true} {
		ev := &Evaluator{policy: p, home: "/home/dev", caseInsensitive: insensitive}
		run := func(cmd string) Verdict {
			return ev.Evaluate(&event.ToolCall{Tool: "Bash", Kind: event.KindShell, Cwd: cwd, Normalized: event.Normalized{Command: cmd}})
		}
		cases := []struct {
			cmd    string
			secret bool
		}{
			{"wc -l web/tools/*.json", false}, // the false alarm: ordinary data files
			{"file web/tools/*.json web/*/*.json", false},
			{"cat .en*", true},               // a real .env is still found
			{"cat keys/*.json", insensitive}, // Credentials.JSON: a secret where names ignore case
			{"cat $DIR/*.json", true},        // run-time parts: cannot be listed, stays possible
			{"cat missing/*.json", true},     // a folder that is not there cannot be checked
		}
		for _, c := range cases {
			v := run(c.cmd)
			got := v.Decision != Allow && (v.RuleID == "secrets.shell_use" || v.RuleID == "secrets.shell_read")
			if got != c.secret {
				t.Errorf("insensitive=%v %q: got %s %q, want secret=%v", insensitive, c.cmd, v.Decision, v.RuleID, c.secret)
			}
		}
	}
}
