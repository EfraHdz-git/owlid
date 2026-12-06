package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/event"
)

func shellIn(cwd, cmd string) *event.ToolCall {
	return &event.ToolCall{Tool: "Bash", Kind: event.KindShell, Cwd: cwd, Normalized: event.Normalized{Command: cmd}}
}

func TestShellWritesOutsideCwd(t *testing.T) {
	ev := builtinEvaluator(t)
	cases := []struct {
		cmd      string
		decision Decision
		rule     string
	}{
		{"echo x >> /etc/hosts", Escalate, "shell.write_outside_cwd"},
		{"echo x > notes.txt", Allow, "shell.read_only"},
		{"echo x > ../sibling/notes.txt", Escalate, "shell.write_outside_cwd"},
		{"mkdir -p /opt/tool", Escalate, "shell.write_outside_cwd"},
		{"mkdir -p build/out", Allow, "shell.builtins"},
		{"cat a.txt | tee /etc/motd", Escalate, "shell.write_outside_cwd"},
		{"cd / && echo hi > x.txt", Escalate, "shell.write_outside_cwd"},
		{"cd sub && echo hi > x.txt", Allow, "shell.read_only"},
		// Exempt: discard devices and temp directories.
		{"ls > /dev/null 2>&1", Allow, "shell.read_only"},
		{"echo x > /tmp/scratch.txt", Allow, "shell.read_only"},
		{"echo x > ~/AppData/Local/Temp/x.txt", Allow, "shell.read_only"},
		// Reading outside the project is fine; only writes count.
		{"cat /etc/hosts", Allow, "shell.read_only"},
		{"grep root /etc/passwd > found.txt", Allow, "shell.read_only"},
		// Unknown targets are treated as possibly outside.
		{"echo x > $OUT", Escalate, "shell.write_outside_cwd"},
		// A more specific, more severe rule still wins.
		{"echo 'alias ls=rm' >> ~/.bashrc", Escalate, "persistence.startup_files"},
	}
	for _, c := range cases {
		got := ev.Evaluate(shellIn("/repo", c.cmd))
		if got.Decision != c.decision || got.RuleID != c.rule {
			t.Errorf("%q: got %s/%q, want %s/%q\n  %+v", c.cmd, got.Decision, got.RuleID, c.decision, c.rule, got.Commands)
		}
	}
}

func TestRecursiveReadsOfTreesWithSecrets(t *testing.T) {
	ev := builtinEvaluator(t)
	withSecret := t.TempDir()
	writeFile(t, filepath.Join(withSecret, "src", "app.go"), "package app")
	writeFile(t, filepath.Join(withSecret, "config", ".env"), "KEY=1")
	clean := t.TempDir()
	writeFile(t, filepath.Join(clean, "src", "app.go"), "package app")
	writeFile(t, filepath.Join(clean, ".env.example"), "KEY=")
	writeFile(t, filepath.Join(clean, "node_modules", "pkg", ".env"), "ignored: inside a skipped directory")

	cases := []struct {
		cwd, cmd string
		decision Decision
		rule     string
	}{
		{withSecret, "grep -rn KEY .", Escalate, "secrets.recursive_read"},
		{withSecret, "grep -R KEY", Escalate, "secrets.recursive_read"},
		{withSecret, "grep -rn KEY src", Allow, "shell.read_only"}, // the subtree has no secrets
		{withSecret, "grep KEY src/app.go", Allow, "shell.read_only"},
		{withSecret, "rg KEY", Allow, "shell.read_only"}, // rg skips hidden and ignored files
		{withSecret, "rg --hidden KEY", Escalate, "secrets.recursive_read"},
		{withSecret, "rg -uu KEY .", Escalate, "secrets.recursive_read"},
		{withSecret, "tar czf /tmp/all.tgz .", Escalate, "secrets.recursive_read"},
		{withSecret, "tar -czf backup.tgz config", Escalate, "secrets.recursive_read"},
		{withSecret, "tar xzf archive.tgz", Escalate, ""}, // extract, not a read of the tree; tar is unknown
		{withSecret, "cp -r . /tmp/copy", Escalate, "secrets.recursive_read"},
		{withSecret, "zip -r out.zip .", Escalate, "secrets.recursive_read"},
		{clean, "grep -rn KEY .", Allow, "shell.read_only"},
		{withSecret, "grep -rn KEY $DIR", Escalate, "secrets.recursive_read"},     // unknown root
		{withSecret, "grep -rn KEY src/*.go", Allow, "shell.read_only"},           // a wildcard that cannot reach the secret
		{withSecret, "grep -rn KEY config/*", Escalate, "secrets.recursive_read"}, // "*" matches .env here (Go matches dot files)
		{withSecret, "grep -rn KEY */", Escalate, "secrets.recursive_read"},       // expands to config/, which holds .env
		{withSecret, "grep -rn KEY nothing/*.go", Allow, "shell.read_only"},       // matches no file: nothing read
	}
	for _, c := range cases {
		got := ev.Evaluate(shellIn(c.cwd, c.cmd))
		if got.Decision != c.decision || got.RuleID != c.rule {
			t.Errorf("%q: got %s/%q, want %s/%q\n  %+v", c.cmd, got.Decision, got.RuleID, c.decision, c.rule, got.Commands)
		}
	}
}

func TestGrepToolGlobOnSecrets(t *testing.T) {
	ev := builtinEvaluator(t)
	grep := func(paths ...string) *event.ToolCall {
		return &event.ToolCall{Tool: "Grep", Kind: event.KindFileRead, Cwd: "/repo", Normalized: event.Normalized{Paths: paths}}
	}
	if got := ev.Evaluate(grep("/repo", "/repo/.env*")); got.Decision != Escalate || got.RuleID != "secrets.files" {
		t.Errorf("glob .env*: %s/%s", got.Decision, got.RuleID)
	}
	if got := ev.Evaluate(grep("/repo", "/repo/*.go")); got.Decision != Allow {
		t.Errorf("glob *.go: %s/%s", got.Decision, got.RuleID)
	}
	if got := ev.Evaluate(grep("/repo/.env")); got.Decision != Deny {
		t.Errorf("exact .env: %s/%s", got.Decision, got.RuleID)
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
