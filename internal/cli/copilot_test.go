package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/posture"
)

func copilotShell(t *testing.T, cmd, cwd string) (map[string]string, string) {
	t.Helper()
	data, _ := json.Marshal(map[string]any{"sessionId": "cop-1", "timestamp": 1765000000000, "cwd": cwd, "toolName": "bash",
		"toolArgs": map[string]any{"command": cmd}})
	stdin = strings.NewReader(string(data))
	t.Cleanup(func() { stdin = os.Stdin })
	code, out, errOut := run("hook", "copilot", "--timeout", "10")
	if code != ExitOK {
		t.Fatalf("hook exit %d: %s", code, errOut) // any other exit code is a deny in Copilot
	}
	var resp map[string]string
	if strings.TrimSpace(out) != "" {
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("output must be one JSON object: %q", out)
		}
	}
	return resp, out
}

func TestCopilotThroughDaemon(t *testing.T) {
	dir := shortHome(t)
	startDaemon(t, dir)
	cwd := t.TempDir()
	if r, _ := copilotShell(t, "go test ./...", cwd); r["permissionDecision"] != "allow" {
		t.Fatalf("safe shell: %v", r)
	}
	// "ask" is denied in Copilot's autopilot and undocumented in VS Code:
	// escalations are parked, never sent as ask.
	r, _ := copilotShell(t, "git push --force", cwd)
	if r["permissionDecision"] != "deny" || !strings.Contains(r["permissionDecisionReason"], "owlid approve") {
		t.Fatalf("escalation must be parked: %v", r)
	}
	if r, _ := copilotShell(t, "cat .env", cwd); r["permissionDecision"] != "deny" {
		t.Fatalf("secret read: %v", r)
	}
}

func TestCopilotOffline(t *testing.T) {
	shortHome(t) // no daemon
	cwd := t.TempDir()
	if r, _ := copilotShell(t, "cat .env", cwd); r["permissionDecision"] != "deny" {
		t.Fatalf("critical deny offline: %v", r)
	}
	if _, out := copilotShell(t, "go test ./...", cwd); strings.TrimSpace(out) != "" {
		t.Fatalf("offline with no critical rule: Copilot's own flow (no output), got %q", out)
	}
}

func TestCopilotInstall(t *testing.T) {
	home := t.TempDir()
	t.Setenv("COPILOT_HOME", filepath.Join(home, ".copilot"))
	exe := filepath.Join(home, "bin", "owlid.exe")
	if err := os.MkdirAll(filepath.Dir(exe), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	file, _ := agentSettings("copilot", home)
	if file != filepath.Join(home, ".copilot", "hooks", "owlid.json") {
		t.Fatalf("hook file %s", file)
	}
	if code, _, errOut := run("init", "copilot", "--settings", file, "--exe", exe); code != ExitOK {
		t.Fatalf("init: %s", errOut)
	}
	var cfg struct {
		Version int `json:"version"`
		Hooks   map[string][]map[string]any
	}
	data, _ := os.ReadFile(file)
	if err := json.Unmarshal(data, &cfg); err != nil || cfg.Version != 1 || len(cfg.Hooks["preToolUse"]) != 1 {
		t.Fatalf("hook file: %s", data)
	}
	h := cfg.Hooks["preToolUse"][0]
	if h["timeoutSec"] != float64(defaultHookTimeout) || !strings.Contains(h["bash"].(string), "hook copilot") {
		t.Fatalf("entry: %v", h)
	}
	if l, d := posture.JSONHook("copilot", file); l != posture.OK {
		t.Fatalf("doctor: %s", d)
	}
	if code, _, errOut := run("uninstall", "copilot", "--settings", file); code != ExitOK {
		t.Fatalf("uninstall: %s", errOut)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("uninstall left the hook file")
	}
}

func TestCopilotHookCommandOnWindows(t *testing.T) {
	data := copilotHooks(`C:\Users\A B\go\bin\owlid.exe`, 600, "windows")
	var cfg struct{ Hooks map[string][]map[string]any }
	_ = json.Unmarshal(data, &cfg)
	h := cfg.Hooks["preToolUse"][0]
	if h["powershell"] != "& 'C:/Users/A B/go/bin/owlid.exe' hook copilot --timeout 600" {
		t.Fatalf("powershell: %v", h["powershell"])
	}
	if h["bash"] != `"C:/Users/A B/go/bin/owlid.exe" hook copilot --timeout 600` {
		t.Fatalf("bash: %v", h["bash"])
	}
	if posture.HookExe(h["powershell"].(string)) != "C:/Users/A B/go/bin/owlid.exe" {
		t.Fatal("doctor cannot read the executable back")
	}
}
