package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/posture"
)

const installUsage = `usage:
  owlid init <claude-code|codex|cursor|antigravity|copilot>      [--settings file] [--exe path] [--timeout 600] [--dry-run]
  owlid init <claude-code|copilot> --managed                     print machine-wide settings that lock Owlid in (for MDM)
  owlid uninstall <claude-code|codex|cursor|antigravity|copilot> [--settings file] [--dry-run]

claude-code edits ~/.claude/settings.json; codex edits $CODEX_HOME/hooks.json
(default ~/.codex/hooks.json). Codex asks you to trust new hooks once: run
/hooks inside Codex after installing. copilot writes ~/.copilot/hooks/owlid.json
($COPILOT_HOME/hooks), read by Copilot CLI, VS Code agent mode and the Copilot app.
`

type installOpts struct {
	agent    string
	settings string
	exe      string
	timeout  int
	dryRun   bool
	managed  bool
}

func parseInstall(name string, args []string, stderr io.Writer) (*installOpts, bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	o := &installOpts{}
	home, _ := os.UserHomeDir()
	exe, _ := os.Executable()
	if len(args) == 0 {
		fmt.Fprint(stderr, installUsage)
		return nil, false
	}
	o.agent = args[0]
	settings, known := agentSettings(o.agent, home)
	fs.StringVar(&o.settings, "settings", settings, "")
	fs.StringVar(&o.exe, "exe", exe, "")
	fs.IntVar(&o.timeout, "timeout", defaultHookTimeout, "")
	fs.BoolVar(&o.dryRun, "dry-run", false, "")
	fs.BoolVar(&o.managed, "managed", false, "")
	if !known || fs.Parse(args[1:]) != nil || fs.NArg() != 0 || o.timeout < 10 {
		fmt.Fprint(stderr, installUsage)
		return nil, false
	}
	return o, true
}

// agentSettings is the file holding an agent's hook configuration.
func agentSettings(agent, home string) (string, bool) { return posture.SettingsFile(agent, home) }

func runInit(args []string, stdout, stderr io.Writer) int {
	o, ok := parseInstall("init", args, stderr)
	if !ok {
		return ExitUsage
	}
	if o.managed {
		switch o.agent {
		case string(event.AgentClaudeCode):
			printManaged(o, runtime.GOOS, stdout)
		case string(event.AgentCopilot):
			printCopilotManaged(o, runtime.GOOS, stdout)
		default:
			fmt.Fprintln(stderr, "owlid init: --managed is for claude-code and copilot (see docs/deploy/enforce.md for the other agents)")
			return ExitUsage
		}
		return ExitOK
	}
	if strings.Contains(filepath.ToSlash(o.exe), "/go-build") {
		fmt.Fprintln(stderr, "owlid init: this binary is a temporary `go run` build; install owlid first or pass --exe")
		return ExitError
	}
	command := hookCommand(o.agent, o.exe, o.timeout, runtime.GOOS)
	switch o.agent {
	case string(event.AgentCopilot):
		return installCopilot(o, runtime.GOOS, true, stdout, stderr)
	case string(event.AgentCursor):
		return installCursor(o, command, true, stdout, stderr)
	case string(event.AgentAntigravity):
		code := installAntigravity(o, command, true, stdout, stderr)
		if code == ExitOK && !o.dryRun {
			fmt.Fprintln(stdout, "next: check the hook in Antigravity CLI with /hooks")
		}
		return code
	}
	code := editSettings(o, stdout, stderr, func(groups []json.RawMessage) []json.RawMessage {
		ours, _ := json.Marshal(map[string]any{
			// ".*" rather than "*": older Claude Code versions treat the matcher
			// as a regex, where "*" is invalid and silently matches nothing.
			// Codex matchers are regexes too.
			"matcher": ".*",
			"hooks":   []map[string]any{{"type": "command", "command": command, "timeout": o.timeout}},
		})
		return append(withoutOwlid(o.agent)(groups), ours)
	})
	if code == ExitOK && !o.dryRun && o.agent == string(event.AgentCodex) {
		fmt.Fprintln(stdout, "next: open Codex and run /hooks to review and trust the Owlid hook (Codex skips untrusted hooks)")
	}
	return code
}

func runUninstall(args []string, stdout, stderr io.Writer) int {
	o, ok := parseInstall("uninstall", args, stderr)
	if !ok {
		return ExitUsage
	}
	switch o.agent {
	case string(event.AgentCopilot):
		return installCopilot(o, runtime.GOOS, false, stdout, stderr)
	case string(event.AgentCursor):
		return installCursor(o, "", false, stdout, stderr)
	case string(event.AgentAntigravity):
		return installAntigravity(o, "", false, stdout, stderr)
	}
	return editSettings(o, stdout, stderr, withoutOwlid(o.agent))
}

// editSettings rewrites hooks.PreToolUse in a Claude Code settings file,
// preserving the order of top-level keys and every hook Owlid does not own.
func editSettings(o *installOpts, stdout, stderr io.Writer, edit func([]json.RawMessage) []json.RawMessage) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "owlid: %s: %v\n", o.settings, err)
		return ExitError
	}
	original, err := os.ReadFile(o.settings)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail(err)
	}
	settings, err := parseOrdered(original)
	if err != nil {
		return fail(err)
	}
	hooks, err := parseOrdered(settings.vals["hooks"])
	if err != nil {
		return fail(fmt.Errorf("hooks: %w", err))
	}
	var groups []json.RawMessage
	if raw, ok := hooks.vals["PreToolUse"]; ok {
		if err := json.Unmarshal(raw, &groups); err != nil {
			return fail(fmt.Errorf("hooks.PreToolUse: %w", err))
		}
	}
	groups = edit(groups)
	if len(groups) == 0 {
		hooks.remove("PreToolUse")
	} else {
		raw, _ := json.Marshal(groups)
		hooks.set("PreToolUse", raw)
	}
	if len(hooks.keys) == 0 {
		settings.remove("hooks")
	} else {
		settings.set("hooks", hooks.marshal())
	}
	out := settings.marshal()

	if o.dryRun {
		fmt.Fprintln(stdout, string(out))
		return ExitOK
	}
	if err := os.MkdirAll(filepath.Dir(o.settings), 0o700); err != nil {
		return fail(err)
	}
	if len(original) > 0 {
		if err := os.WriteFile(o.settings+".owlid-backup", original, 0o600); err != nil {
			return fail(err)
		}
	}
	if err := os.WriteFile(o.settings, append(out, '\n'), 0o600); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "updated %s (backup: %s.owlid-backup)\n", o.settings, o.settings)
	return ExitOK
}

// hookCommand builds the command line an agent runs for each tool call.
// Codex on Windows runs hook commands through PowerShell, where a quoted
// path followed by arguments is a syntax error (the hook then "fails" and
// Codex runs the tool anyway). So for Codex on Windows the path is left bare
// when it is safe, or invoked with PowerShell's call operator otherwise.
func hookCommand(agent, exe string, timeout int, goos string) string {
	if goos == "windows" { // by target OS, not host: filepath.ToSlash is a no-op off Windows
		exe = strings.ReplaceAll(exe, `\`, "/")
	}
	args := fmt.Sprintf("hook %s --timeout %d", agent, timeout)
	if shellFormsForPowerShell[agent] && goos == "windows" {
		if !strings.ContainsAny(exe, " '\"&;`$()") {
			return exe + " " + args
		}
		return fmt.Sprintf("& '%s' %s", strings.ReplaceAll(exe, "'", "''"), args)
	}
	return fmt.Sprintf("%q %s", exe, args)
}

// withoutOwlid returns a filter that drops the hook groups Owlid installed
// for agent, keeping every other hook.
func withoutOwlid(agent string) func([]json.RawMessage) []json.RawMessage {
	marker := " hook " + agent
	return func(groups []json.RawMessage) []json.RawMessage {
		out := groups[:0:0]
		for _, g := range groups {
			var probe struct {
				Hooks []struct {
					Command string `json:"command"`
				} `json:"hooks"`
			}
			ours := false
			if json.Unmarshal(g, &probe) == nil {
				for _, h := range probe.Hooks {
					if strings.Contains(h.Command, "owlid") && strings.Contains(h.Command, marker) {
						ours = true
					}
				}
			}
			if !ours {
				out = append(out, g)
			}
		}
		return out
	}
}

// orderedObject is a JSON object that remembers its key order.
type orderedObject struct {
	keys []string
	vals map[string]json.RawMessage
}

func parseOrdered(data []byte) (*orderedObject, error) {
	o := &orderedObject{vals: map[string]json.RawMessage{}}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // editors on Windows add a BOM
	if t := bytes.TrimSpace(data); len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return o, nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		o.set(key, raw)
	}
	return o, nil
}

func (o *orderedObject) set(key string, raw json.RawMessage) {
	if _, ok := o.vals[key]; !ok {
		o.keys = append(o.keys, key)
	}
	o.vals[key] = raw
}

func (o *orderedObject) remove(key string) {
	delete(o.vals, key)
	for i, k := range o.keys {
		if k == key {
			o.keys = append(o.keys[:i], o.keys[i+1:]...)
			return
		}
	}
}

func (o *orderedObject) marshal() []byte {
	var b bytes.Buffer
	b.WriteString("{")
	for i, k := range o.keys {
		if i > 0 {
			b.WriteString(",")
		}
		name, _ := json.Marshal(k)
		b.WriteString("\n  ")
		b.Write(name)
		b.WriteString(": ")
		var val bytes.Buffer
		if err := json.Indent(&val, o.vals[k], "  ", "  "); err != nil {
			val.Reset()
			val.Write(o.vals[k])
		}
		b.Write(val.Bytes())
	}
	if len(o.keys) > 0 {
		b.WriteString("\n")
	}
	b.WriteString("}")
	return b.Bytes()
}
