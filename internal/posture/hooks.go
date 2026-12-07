// Package posture inspects whether this machine's agents are supervised:
// which agents are installed and whether Owlid's hook is in place for each.
// `owlid doctor` shows it to the developer; the daemon reports it to the hub
// (phase 7), which turns drift into security findings.
package posture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Level is a check's outcome (the order matters: worse is higher).
type Level int

// Levels.
const (
	OK Level = iota
	Warn
	Fail
)

// SettingsFile is the file holding an agent's hook configuration.
func SettingsFile(agent, home string) (string, bool) {
	switch agent {
	case "claude-code":
		return filepath.Join(home, ".claude", "settings.json"), true
	case "codex":
		if dir := os.Getenv("CODEX_HOME"); dir != "" {
			return filepath.Join(dir, "hooks.json"), true
		}
		return filepath.Join(home, ".codex", "hooks.json"), true
	case "cursor":
		return filepath.Join(home, ".cursor", "hooks.json"), true
	case "antigravity":
		return filepath.Join(home, ".gemini", "config", "hooks.json"), true
	case "copilot":
		return filepath.Join(CopilotHome(home), "hooks", "owlid.json"), true
	}
	return "", false
}

// CopilotHome is GitHub Copilot's configuration folder ($COPILOT_HOME, else ~/.copilot).
func CopilotHome(home string) string {
	if dir := os.Getenv("COPILOT_HOME"); dir != "" {
		return dir
	}
	return filepath.Join(home, ".copilot")
}

// CopilotPolicyFile is where a machine-wide Copilot policy hook goes, per OS.
var CopilotPolicyFile = map[string]string{
	"darwin":  "/etc/github-copilot/policy.d/owlid.json",
	"linux":   "/etc/github-copilot/policy.d/owlid.json",
	"windows": `C:\ProgramData\GitHub\Copilot\policy.d\owlid.json`,
}

// IsOwlidHook reports whether a hook command runs Owlid for agent.
func IsOwlidHook(command, agent string) bool {
	return strings.Contains(command, "owlid") && strings.Contains(command, " hook "+agent)
}

// ClaudeHook checks Claude Code's settings file for Owlid's PreToolUse hook.
func ClaudeHook(settings string) (Level, string) {
	data, err := os.ReadFile(settings)
	if err != nil {
		return Fail, "cannot read " + settings + ": run `owlid init claude-code`"
	}
	var s struct {
		Hooks map[string][]struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return Fail, fmt.Sprintf("%s is not valid JSON: %v", settings, err)
	}
	for _, g := range s.Hooks["PreToolUse"] {
		for _, h := range g.Hooks {
			if !strings.Contains(h.Command, "owlid") || !strings.Contains(h.Command, " hook claude-code") {
				continue
			}
			exe := strings.Trim(strings.SplitN(h.Command, `" `, 2)[0], `"`)
			if _, err := os.Stat(exe); err != nil {
				return Fail, "installed, but " + exe + " does not exist: rerun `owlid init claude-code`"
			}
			if g.Matcher == "*" {
				return Warn, `matcher "*" is ignored by older Claude Code versions: rerun ` + "`owlid init claude-code`"
			}
			return OK, "installed (" + exe + ")"
		}
	}
	return Fail, "not installed: run `owlid init claude-code`"
}

// CodexHook checks Codex's hooks file. Codex fails open: a hook that is
// missing, untrusted or fails to start leaves Codex unsupervised, silently.
func CodexHook(hooksFile, goos string) (Level, string) {
	data, err := os.ReadFile(hooksFile)
	if err != nil {
		return Fail, "Codex is installed but Owlid is not hooked in (Codex runs unsupervised): run `owlid init codex`"
	}
	var s struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return Fail, fmt.Sprintf("%s is not valid JSON: %v", hooksFile, err)
	}
	for _, g := range s.Hooks["PreToolUse"] {
		for _, h := range g.Hooks {
			if !strings.Contains(h.Command, "owlid") || !strings.Contains(h.Command, " hook codex") {
				continue
			}
			if goos == "windows" && strings.HasPrefix(h.Command, `"`) {
				return Fail, "the command starts with a quoted path, which PowerShell cannot run; Codex treats the hook as failed and runs every tool unsupervised: rerun `owlid init codex`"
			}
			exe := HookExe(h.Command)
			if _, err := os.Stat(exe); err != nil {
				return Fail, "installed, but " + exe + " does not exist (Codex runs unsupervised): rerun `owlid init codex`"
			}
			return OK, "installed (" + exe + "); make sure it is trusted in Codex with /hooks"
		}
	}
	return Fail, "Codex is installed but Owlid is not hooked in (Codex runs unsupervised): run `owlid init codex`"
}

// JSONHook checks Cursor's and Antigravity's hooks by finding Owlid's
// command anywhere in the file. Cursor's hook is failClosed (a broken hook
// blocks every gated action); Antigravity's failure behavior is
// undocumented, so a broken hook may leave it unsupervised.
func JSONHook(agent, file string) (Level, string) {
	missing := "installed, but Owlid is not hooked in: run `owlid init " + agent + "`"
	data, err := os.ReadFile(file)
	if err != nil {
		return Fail, missing
	}
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return Fail, file + " is not valid JSON: " + err.Error()
	}
	for _, cmd := range HookCommands(root) {
		if !IsOwlidHook(cmd, agent) {
			continue
		}
		exe := HookExe(cmd)
		if _, err := os.Stat(exe); err != nil {
			return Fail, "installed, but " + exe + " does not exist: rerun `owlid init " + agent + "`"
		}
		detail := "installed (" + exe + ")"
		switch agent {
		case "antigravity":
			detail += "; check it is enabled with /hooks"
		case "copilot":
			detail += "; a repository's .github/copilot/settings.json can switch user hooks off with disableAllHooks (the machine-wide policy hook from `owlid init copilot --managed` cannot be)"
		}
		return OK, detail
	}
	return Fail, missing
}

// HookCommands collects every "command" string in a decoded JSON tree.
func HookCommands(v any) []string {
	var out []string
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if s, ok := x.(string); ok && (k == "command" || k == "bash" || k == "powershell") {
				out = append(out, s)
			} else {
				out = append(out, HookCommands(x)...)
			}
		}
	case []any:
		for _, x := range t {
			out = append(out, HookCommands(x)...)
		}
	}
	return out
}

// HookExe extracts the executable from a hook command in any of the forms
// `owlid init` writes.
func HookExe(cmd string) string {
	cmd = strings.TrimPrefix(cmd, "& ")
	for _, q := range []string{`"`, "'"} {
		if strings.HasPrefix(cmd, q) {
			rest := cmd[1:]
			if i := strings.Index(rest, q+" "); i >= 0 {
				return strings.ReplaceAll(rest[:i], "''", "'")
			}
		}
	}
	exe, _, _ := strings.Cut(cmd, " ")
	return exe
}
