// Package backup keeps versioned copies of what AI coding agents remember:
// conversations (so they can be resumed) and memory, rules and skill files
// (so an agent does not forget everything when they are lost). Copies are
// local, compressed and content-addressed; a restore is checked against
// the SHA-256 recorded at backup time before it is reported as done.
package backup

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Kinds of backed-up files.
const (
	KindConversation = "conversation" // an agent session log (append-only JSON lines)
	KindPart         = "part"         // a file belonging to a conversation (subagents, metadata)
	KindMemory       = "memory"       // an agent's memory files
	KindRules        = "rules"        // user-level instructions, skills, agents, commands
)

// Source is a file to keep.
type Source struct {
	Path    string
	Agent   string // claude-code, codex, antigravity
	Kind    string
	Session string // the conversation it belongs to (conversations and parts)
	Log     bool   // append-only: copied incrementally, complete lines only
}

// maxFile skips files no agent writes for context (a stray dump).
const maxFile = 1 << 30

// Sources lists what to keep under home. Settings and credentials files
// are never included: only conversations, memory and instructions.
func Sources(home string) []Source {
	var out []Source
	walk := func(root string, fn func(p string, d fs.DirEntry)) {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() && p != root {
					return fs.SkipDir
				}
				return nil
			}
			if !d.IsDir() {
				fn(p, d)
			}
			return nil
		})
	}
	claude := filepath.Join(home, ".claude")
	projects := filepath.Join(claude, "projects")
	walk(projects, func(p string, _ fs.DirEntry) {
		rel, err := filepath.Rel(projects, p)
		if err != nil {
			return
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		switch {
		case len(parts) == 2 && strings.HasSuffix(parts[1], ".jsonl"):
			out = append(out, Source{Path: p, Agent: "claude-code", Kind: KindConversation, Session: strings.TrimSuffix(parts[1], ".jsonl"), Log: true})
		case len(parts) >= 3 && parts[1] == "memory":
			out = append(out, Source{Path: p, Agent: "claude-code", Kind: KindMemory})
		case len(parts) >= 3:
			out = append(out, Source{Path: p, Agent: "claude-code", Kind: KindPart, Session: parts[1], Log: strings.HasSuffix(p, ".jsonl")})
		}
	})
	if fileExists(filepath.Join(claude, "CLAUDE.md")) {
		out = append(out, Source{Path: filepath.Join(claude, "CLAUDE.md"), Agent: "claude-code", Kind: KindRules})
	}
	for _, dir := range []string{"skills", "agents", "commands"} {
		walk(filepath.Join(claude, dir), func(p string, _ fs.DirEntry) {
			out = append(out, Source{Path: p, Agent: "claude-code", Kind: KindRules})
		})
	}

	codex := os.Getenv("CODEX_HOME")
	if codex == "" {
		codex = filepath.Join(home, ".codex")
	}
	walk(filepath.Join(codex, "sessions"), func(p string, _ fs.DirEntry) {
		if strings.HasSuffix(p, ".jsonl") {
			out = append(out, Source{Path: p, Agent: "codex", Kind: KindConversation, Session: codexSession(filepath.Base(p)), Log: true})
		}
	})
	for _, f := range []string{"AGENTS.md", "instructions.md"} {
		if fileExists(filepath.Join(codex, f)) {
			out = append(out, Source{Path: filepath.Join(codex, f), Agent: "codex", Kind: KindRules})
		}
	}
	walk(filepath.Join(codex, "skills"), func(p string, _ fs.DirEntry) {
		out = append(out, Source{Path: p, Agent: "codex", Kind: KindRules})
	})

	// GitHub Copilot (CLI and VS Code's Copilot harness): one folder per
	// session under session-state, its log in events.jsonl.
	copilot := os.Getenv("COPILOT_HOME")
	if copilot == "" {
		copilot = filepath.Join(home, ".copilot")
	}
	states := filepath.Join(copilot, "session-state")
	walk(states, func(p string, _ fs.DirEntry) {
		rel, err := filepath.Rel(states, p)
		if err != nil {
			return
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if len(parts) < 2 || strings.HasPrefix(parts[0], ".") {
			return
		}
		src := Source{Path: p, Agent: "copilot", Kind: KindPart, Session: parts[0], Log: strings.HasSuffix(p, ".jsonl")}
		if len(parts) == 2 && parts[1] == "events.jsonl" {
			src.Kind = KindConversation
		}
		out = append(out, src)
	})
	if fileExists(filepath.Join(copilot, "copilot-instructions.md")) {
		out = append(out, Source{Path: filepath.Join(copilot, "copilot-instructions.md"), Agent: "copilot", Kind: KindRules})
	}
	for _, dir := range []string{"instructions", "skills", "agents"} {
		walk(filepath.Join(copilot, dir), func(p string, _ fs.DirEntry) {
			out = append(out, Source{Path: p, Agent: "copilot", Kind: KindRules})
		})
	}

	gemini := filepath.Join(home, ".gemini")
	if fileExists(filepath.Join(gemini, "GEMINI.md")) {
		out = append(out, Source{Path: filepath.Join(gemini, "GEMINI.md"), Agent: "antigravity", Kind: KindRules})
	}
	walk(filepath.Join(gemini, "antigravity-cli", "brain"), func(p string, _ fs.DirEntry) {
		out = append(out, Source{Path: p, Agent: "antigravity", Kind: KindMemory})
	})
	return out
}

// codexSession takes the session id from rollout-<time>-<id>.jsonl.
func codexSession(name string) string {
	name = strings.TrimSuffix(strings.TrimPrefix(name, "rollout-"), ".jsonl")
	// <YYYY-MM-DDTHH-MM-SS>-<uuid>: the time is 19 characters.
	if len(name) > 20 && name[19] == '-' {
		return name[20:]
	}
	return name
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
