package posture

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Agent is one coding agent's supervision state on this machine.
type Agent struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	Hooked    bool   `json:"hooked"`
	Detail    string `json:"detail,omitempty"`
}

// Report is what a daemon tells the hub about its machine (no content).
type Report struct {
	Agents       []Agent   `json:"agents"`
	Managed      bool      `json:"managed"` // Claude Code's managed settings lock Owlid's hook
	Gateway      bool      `json:"gateway"` // Owlid's MCP gateway is registered with Claude Code
	Profile      string    `json:"profile"`
	Version      string    `json:"version"`
	Unsupervised []Session `json:"unsupervised,omitempty"`
	// MCPServers are the MCP servers configured for agents (name and what
	// runs, nothing else), for the "new MCP server" hunt.
	MCPServers []MCPServer `json:"mcp_servers"`
}

// Session is an agent session seen using tools.
type Session struct {
	Agent    string    `json:"agent"`
	ID       string    `json:"session_id"`
	Project  string    `json:"project"`
	LastTool time.Time `json:"last_tool"`
}

// ManagedSettings is Claude Code's system-wide managed settings file per OS.
var ManagedSettings = map[string]string{
	"darwin":  "/Library/Application Support/ClaudeCode/managed-settings.json",
	"linux":   "/etc/claude-code/managed-settings.json",
	"windows": `C:\Program Files\ClaudeCode\managed-settings.json`,
}

// ManagedMCP is Claude Code's system-wide managed MCP file per OS.
var ManagedMCP = map[string]string{
	"darwin":  "/Library/Application Support/ClaudeCode/managed-mcp.json",
	"linux":   "/etc/claude-code/managed-mcp.json",
	"windows": `C:\Program Files\ClaudeCode\managed-mcp.json`,
}

// Agents checks each supported agent under home: installed when its
// configuration folder exists, hooked when Owlid's hook is in place.
func Agents(home, goos string) []Agent {
	var out []Agent
	for _, name := range []string{"claude-code", "codex", "cursor", "antigravity", "copilot"} {
		file, _ := SettingsFile(name, home)
		dir := filepath.Dir(file)
		switch name {
		case "antigravity":
			dir = filepath.Join(home, ".gemini")
		case "copilot":
			dir = CopilotHome(home)
		}
		a := Agent{Name: name}
		if _, err := os.Stat(dir); err != nil {
			out = append(out, a)
			continue
		}
		a.Installed = true
		var l Level
		switch name {
		case "claude-code":
			l, a.Detail = ClaudeHook(file)
		case "codex":
			l, a.Detail = CodexHook(file, goos)
		default:
			l, a.Detail = JSONHook(name, file)
		}
		a.Hooked = l != Fail
		out = append(out, a)
	}
	return out
}

// Managed reports whether Claude Code's managed settings hold Owlid's hook.
func Managed(goos string) bool {
	f, ok := ManagedSettings[goos]
	if !ok {
		return false
	}
	l, _ := ClaudeHook(f)
	return l != Fail
}

// Gateway reports whether Owlid's gateway is registered with Claude Code
// (user scope).
func Gateway(home string) bool {
	data, err := os.ReadFile(filepath.Join(home, ".claude.json"))
	if err != nil {
		return false
	}
	var c struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
	}
	return json.Unmarshal(data, &c) == nil && c.MCPServers["owlid"] != nil
}

// sessionTail is how much of a session file is read: the last tool use is
// near the end.
const sessionTail = 1 << 20

// ClaudeSessions lists Claude Code sessions under home that used tools
// since the given time, from the session files' tails. Only identifiers,
// project folders and timestamps are read; Owlid's own gateway tools are
// left out (the gateway records those itself).
func ClaudeSessions(home string, since time.Time) []Session {
	files, _ := filepath.Glob(filepath.Join(home, ".claude", "projects", "*", "*.jsonl"))
	var out []Session
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil || st.ModTime().Before(since) {
			continue
		}
		last := lastToolUse(f, st.Size())
		if last.IsZero() || last.Before(since) {
			continue
		}
		out = append(out, Session{Agent: "claude-code", ID: strings.TrimSuffix(filepath.Base(f), ".jsonl"),
			Project: filepath.Base(filepath.Dir(f)), LastTool: last})
	}
	return out
}

func lastToolUse(path string, size int64) time.Time {
	f, err := os.Open(path)
	if err != nil {
		return time.Time{}
	}
	defer func() { _ = f.Close() }()
	off := max(size-sessionTail, 0)
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return time.Time{}
	}
	var last time.Time
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), sessionTail)
	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.Contains(line, []byte(`"tool_use"`)) {
			continue
		}
		var l struct {
			Type      string    `json:"type"`
			Timestamp time.Time `json:"timestamp"`
			Message   struct {
				Content []struct {
					Type string `json:"type"`
					Name string `json:"name"`
				} `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal(line, &l) != nil || l.Type != "assistant" {
			continue
		}
		for _, c := range l.Message.Content {
			if c.Type == "tool_use" && !strings.HasPrefix(c.Name, "mcp__owlid__") && l.Timestamp.After(last) {
				last = l.Timestamp
			}
		}
	}
	return last
}
