package notify

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/policy"
)

// Plain words for people deciding a request: what the agent says it is
// doing (its own claim), and what Owlid sees the action do. Neither
// replaces the exact action, which approval screens keep visible.

// Purpose is the agent's stated intent, or a short description Owlid
// builds from the action when the agent gave none.
func Purpose(tc event.ToolCall) string {
	if tc.Intent != "" {
		return tc.Intent
	}
	return Action(tc)
}

// Action describes what the call does, from Owlid's own analysis.
func Action(tc event.ToolCall) string {
	n := tc.Normalized
	switch {
	case tc.Kind == event.KindShell || (tc.Kind == "" && n.Command != ""):
		return shellAction(n)
	}
	switch tc.Kind {
	case event.KindShell:
		return shellAction(n)
	case event.KindFileWrite:
		return "Changes " + names(n.Paths)
	case event.KindFileRead:
		return "Reads " + names(n.Paths)
	case event.KindWeb:
		return "Fetches " + strings.Join(n.URLs, ", ")
	case event.KindMCP:
		return "Uses the tool " + strings.TrimPrefix(strings.ReplaceAll(tc.Tool, "__", " "), "mcp ")
	case event.KindSpawnAgent:
		return "Starts another agent"
	case event.KindQuestion:
		return "Asks you a question"
	}
	return "Uses " + tc.Tool
}

func shellAction(n event.Normalized) string {
	if n.Shell != "" { // PowerShell: name the first command
		f := strings.Fields(n.Command)
		if len(f) == 0 {
			return "Runs a PowerShell command"
		}
		return "Runs PowerShell (" + f[0] + "...)"
	}
	cmds := policy.AnalyzeShell(n.Command)
	var progs, writes []string
	opaque := false
	for _, c := range cmds {
		if c.Opaque != "" {
			opaque = true
		}
		if c.Program != "" && !slices.Contains(progs, c.Program) && c.Program != "echo" && c.Program != "true" {
			progs = append(progs, c.Program)
		}
		for _, w := range c.Writes {
			if w != "/dev/null" && !slices.Contains(writes, w) {
				writes = append(writes, w)
			}
		}
	}
	if len(progs) == 0 {
		return "Runs a shell command"
	}
	out := "Runs " + list(progs, 5)
	switch {
	case len(writes) > 0:
		out += "; writes " + names(writes)
	case !opaque:
		out += "; writes no files"
	}
	return out
}

func names(paths []string) string {
	if len(paths) == 0 {
		return "files"
	}
	b := make([]string, 0, len(paths))
	for _, p := range paths {
		b = append(b, filepath.Base(filepath.FromSlash(p)))
	}
	return list(b, 3)
}

// list is "a, b and c" (and "n more" past max).
func list(items []string, max int) string {
	if len(items) > max {
		return strings.Join(items[:max], ", ") + fmt.Sprintf(" and %d more", len(items)-max)
	}
	if len(items) <= 1 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}
