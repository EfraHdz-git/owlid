package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/EfraHdz-git/owlid/internal/adapter/cursor"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/posture"
)

// Cursor events Owlid registers for. preToolUse covers what the dedicated
// events do not: edits, deletes, searches and subagents.
var cursorEvents = []struct{ name, matcher string }{
	{cursor.EventShell, ""},
	{cursor.EventMCP, ""},
	{cursor.EventRead, ""},
	{cursor.EventTool, "Write|Delete|Grep|Task"},
}

// installCursor edits ~/.cursor/hooks.json ({"version": 1, "hooks": {event:
// [{command, ...}]}}), keeping every hook Owlid does not own. failClosed
// makes Cursor block the action if the hook crashes, times out or prints
// nothing, so an unsupervised Cursor fails safe.
func installCursor(o *installOpts, command string, install bool, stdout, stderr io.Writer) int {
	return editJSONFile(o, stdout, stderr, func(root *orderedObject) error {
		if _, ok := root.vals["version"]; !ok {
			root.set("version", json.RawMessage("1"))
		}
		hooks, err := parseOrdered(root.vals["hooks"])
		if err != nil {
			return fmt.Errorf("hooks: %w", err)
		}
		for _, ev := range cursorEvents {
			var list []json.RawMessage
			if raw, ok := hooks.vals[ev.name]; ok {
				if err := json.Unmarshal(raw, &list); err != nil {
					return fmt.Errorf("hooks.%s: %w", ev.name, err)
				}
			}
			kept := list[:0:0]
			for _, h := range list {
				var probe struct {
					Command string `json:"command"`
				}
				if json.Unmarshal(h, &probe) == nil && isOwlidHook(probe.Command, "cursor") {
					continue
				}
				kept = append(kept, h)
			}
			if install {
				entry := map[string]any{"command": command, "timeout": o.timeout, "failClosed": true}
				if ev.matcher != "" {
					entry["matcher"] = ev.matcher
				}
				ours, _ := json.Marshal(entry)
				kept = append(kept, ours)
			}
			if len(kept) == 0 {
				hooks.remove(ev.name)
			} else {
				raw, _ := json.Marshal(kept)
				hooks.set(ev.name, raw)
			}
		}
		root.set("hooks", hooks.marshal())
		return nil
	})
}

// installAntigravity edits ~/.gemini/config/hooks.json, whose top-level
// keys are named hook groups; Owlid owns the "owlid" group.
func installAntigravity(o *installOpts, command string, install bool, stdout, stderr io.Writer) int {
	return editJSONFile(o, stdout, stderr, func(root *orderedObject) error {
		root.remove("owlid")
		if install {
			group, _ := json.Marshal(map[string]any{
				"enabled": true,
				"PreToolUse": []any{map[string]any{
					"matcher": ".*",
					"hooks":   []any{map[string]any{"type": "command", "command": command, "timeout": o.timeout}},
				}},
			})
			root.set("owlid", group)
		}
		return nil
	})
}

func isOwlidHook(command, agent string) bool { return posture.IsOwlidHook(command, agent) }

// editJSONFile applies edit to a JSON object file, preserving key order,
// writing a backup first, or printing the result with --dry-run.
func editJSONFile(o *installOpts, stdout, stderr io.Writer, edit func(*orderedObject) error) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "owlid: %s: %v\n", o.settings, err)
		return ExitError
	}
	original, err := os.ReadFile(o.settings)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail(err)
	}
	root, err := parseOrdered(original)
	if err != nil {
		return fail(err)
	}
	if err := edit(root); err != nil {
		return fail(err)
	}
	out := root.marshal()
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

// shellFormsForPowerShell lists agents known or assumed to run hook commands
// through PowerShell on Windows: Codex (verified live), Cursor (documented),
// Antigravity (not documented; the bare-path form works in every shell).
var shellFormsForPowerShell = map[string]bool{
	string(event.AgentCodex): true, string(event.AgentCursor): true, string(event.AgentAntigravity): true,
	string(event.AgentCopilot): true, // the "powershell" command runs in PowerShell (documented)
}
