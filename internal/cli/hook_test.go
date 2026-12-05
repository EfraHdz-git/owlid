package cli

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/daemon"
	"github.com/EfraHdz-git/owlid/internal/ipc"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

// shortHome makes an OWLID_HOME whose socket path fits Unix socket limits
// (t.TempDir can be too long on macOS).
func shortHome(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "owl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv(paths.EnvHome, dir)
	return dir
}

func startDaemon(t *testing.T, dir string) {
	t.Helper()
	key, err := audit.LoadOrCreateKey(paths.DeviceKey(dir))
	if err != nil {
		t.Fatal(err)
	}
	store, err := audit.Open(paths.AuditDB(dir), key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := ipc.Listen(paths.Socket(dir))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = ipc.Serve(ctx, l, daemon.New(store, slog.New(slog.NewTextHandler(io.Discard, nil))).Handle)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = store.Close()
	})
}

func hookPayload(tool, input, cwd string) string {
	b, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": cwd,
		"tool_name": tool, "tool_input": json.RawMessage(input),
	})
	return string(b)
}

func runHookWith(t *testing.T, payload string) (decision, reason string) {
	t.Helper()
	stdin = strings.NewReader(payload)
	t.Cleanup(func() { stdin = os.Stdin })
	code, out, errOut := run("hook", "claude-code", "--timeout", "10")
	if code != ExitOK {
		t.Fatalf("hook exit %d: %s", code, errOut)
	}
	if strings.TrimSpace(out) == "" {
		return "", ""
	}
	var resp struct {
		H struct {
			Decision string `json:"permissionDecision"`
			Reason   string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("hook output %q: %v", out, err)
	}
	return resp.H.Decision, resp.H.Reason
}

func TestHookWithDaemon(t *testing.T) {
	dir := shortHome(t)
	startDaemon(t, dir)
	cwd := t.TempDir()
	cases := []struct {
		tool, input, want, reasonHas string
	}{
		{"Bash", `{"command":"git status"}`, "allow", "git.read"},
		{"Bash", `{"command":"ls; git push --force"}`, "ask", "git.force_push"},
		{"Read", `{"file_path":".env"}`, "deny", "secrets.files"},
		{"Edit", `{"file_path":"main.go"}`, "allow", "files.write"},
	}
	for _, c := range cases {
		got, reason := runHookWith(t, hookPayload(c.tool, c.input, cwd))
		if got != c.want || !strings.Contains(reason, c.reasonHas) {
			t.Errorf("%s %s: got %q (%q), want %q with %q", c.tool, c.input, got, reason, c.want, c.reasonHas)
		}
	}

	code, out, errOut := run("audit", "verify")
	if code != ExitOK || !strings.Contains(out, "4 entries") {
		t.Fatalf("audit verify: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, _ := run("audit", "tail", "-n", "2"); code != ExitOK || !strings.Contains(out, "secrets.files") {
		t.Fatalf("audit tail: %q", out)
	}
}

func TestHookOfflineFallsBackToCriticalRules(t *testing.T) {
	shortHome(t) // no daemon running
	cwd := t.TempDir()
	if got, reason := runHookWith(t, hookPayload("Read", `{"file_path":".env"}`, cwd)); got != "deny" || !strings.Contains(reason, "daemon offline") {
		t.Errorf(".env offline: %q %q", got, reason)
	}
	if got, _ := runHookWith(t, hookPayload("Bash", `{"command":"git push --force"}`, cwd)); got != "" {
		t.Errorf("non-critical offline must defer to the agent, got %q", got)
	}
}

func TestHookIgnoresOtherEventsAndGarbage(t *testing.T) {
	shortHome(t)
	for _, payload := range []string{`{"hook_event_name":"Stop"}`, `not json`} {
		if got, _ := runHookWith(t, payload); got != "" {
			t.Errorf("%s: got %q, want silence", payload, got)
		}
	}
}

func TestDaemonRefusesSecondInstance(t *testing.T) {
	dir := shortHome(t)
	startDaemon(t, dir)
	if _, err := ipc.Listen(paths.Socket(dir)); err != ipc.ErrRunning {
		t.Fatalf("err=%v, want ErrRunning", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if resp, err := ipc.Call(ctx, paths.Socket(dir), ipc.Request{Type: ipc.TypePing}); err != nil || resp.Version == "" {
		t.Fatalf("ping: %+v %v", resp, err)
	}
}

func TestInitAndUninstallPreserveOtherSettings(t *testing.T) {
	settings := filepath.Join(t.TempDir(), "settings.json")
	original := `{
  "model": "opus",
  "hooks": {
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other-tool check"}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "notify"}]}]
  },
  "theme": "dark"
}`
	if err := os.WriteFile(settings, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "owlid.exe")
	for range 2 { // idempotent
		if code, _, errOut := run("init", "claude-code", "--settings", settings, "--exe", exe); code != ExitOK {
			t.Fatalf("init: %s", errOut)
		}
	}
	got, _ := os.ReadFile(settings)
	s := string(got)
	if strings.Count(s, "hook claude-code") != 1 || !strings.Contains(s, `"matcher": ".*"`) ||
		!strings.Contains(s, "other-tool check") || !strings.Contains(s, `"notify"`) {
		t.Fatalf("after init:\n%s", s)
	}
	if strings.Index(s, `"model"`) > strings.Index(s, `"hooks"`) || strings.Index(s, `"hooks"`) > strings.Index(s, `"theme"`) {
		t.Fatalf("top-level key order changed:\n%s", s)
	}
	if _, err := os.Stat(settings + ".owlid-backup"); err != nil {
		t.Fatal("no backup written")
	}

	if code, _, errOut := run("uninstall", "claude-code", "--settings", settings); code != ExitOK {
		t.Fatalf("uninstall: %s", errOut)
	}
	got, _ = os.ReadFile(settings)
	if s := string(got); strings.Contains(s, "hook claude-code") || !strings.Contains(s, "other-tool check") {
		t.Fatalf("after uninstall:\n%s", s)
	}
}

func TestInitRejectsGoRunBinary(t *testing.T) {
	settings := filepath.Join(t.TempDir(), "settings.json")
	exe := filepath.Join(os.TempDir(), "go-build123", "b001", "exe", "owlid")
	if code, _, _ := run("init", "claude-code", "--settings", settings, "--exe", exe); code != ExitError {
		t.Fatalf("code=%d", code)
	}
}

// A repository cannot switch supervision off by pointing OWLID_HOME at an
// empty folder: when no daemon runs there, the default one is used.
func TestSupervisedDirIgnoresADeadOverride(t *testing.T) {
	home := shortHome(t) // unix socket paths are short on macOS
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv(paths.EnvHome, filepath.Join(t.TempDir(), "nothing-here"))
	if dir, _ := supervisedDir(); dir != os.Getenv(paths.EnvHome) {
		t.Fatalf("with no daemon anywhere, keep the override (offline rules apply): %s", dir)
	}
	def := filepath.Join(home, ".owlid")
	_ = os.MkdirAll(def, 0o700)
	startDaemon(t, def)
	if dir, _ := supervisedDir(); dir != def {
		t.Fatalf("a dead override must fall back to the running default daemon: %s", dir)
	}
	live := shortHome(t) // also sets OWLID_HOME to it
	startDaemon(t, live)
	if dir, _ := supervisedDir(); dir != live {
		t.Fatalf("a live override (a second profile) is respected: %s", dir)
	}
}
