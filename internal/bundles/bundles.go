// Package bundles writes company context (rules and skills from the hub)
// into each installed agent's own files: a marked Owlid block in its global
// instruction file, and owlid-<name> skill folders. It only ever changes
// its own block and folders it created (they carry a marker file).
package bundles

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Bundle is one bundle as the hub sends it to a device.
type Bundle struct {
	Name           string   `json:"name"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Kind           string   `json:"kind"` // rules or skill
	Content        string   `json:"content"`
	Classification string   `json:"classification"`
	Agents         []string `json:"agents,omitempty"`
	Revision       int      `json:"revision"`
}

// Context is the device's set of bundles.
type Context struct {
	Version int      `json:"version"`
	Bundles []Bundle `json:"bundles"`
}

// Target is where one agent reads instructions and skills.
type Target struct {
	Agent  string
	Rules  string // global instruction file
	Skills string // skills directory ("" : skills go into the rules block)
}

const (
	begin  = "<!-- owlid:begin (managed by Owlid from your company hub; edits inside this block are replaced) -->"
	end    = "<!-- owlid:end -->"
	marker = ".owlid" // in skill folders Owlid created
)

// Targets lists the agents installed under home (their config folder exists).
func Targets(home string) []Target {
	codex := os.Getenv("CODEX_HOME")
	if codex == "" {
		codex = filepath.Join(home, ".codex")
	}
	copilot := os.Getenv("COPILOT_HOME")
	if copilot == "" {
		copilot = filepath.Join(home, ".copilot")
	}
	all := []Target{
		{"claude-code", filepath.Join(home, ".claude", "CLAUDE.md"), filepath.Join(home, ".claude", "skills")},
		{"codex", filepath.Join(codex, "AGENTS.md"), filepath.Join(codex, "skills")},
		{"antigravity", filepath.Join(home, ".gemini", "GEMINI.md"), ""},
		{"copilot", filepath.Join(copilot, "copilot-instructions.md"), filepath.Join(copilot, "skills")},
	}
	var out []Target
	for _, t := range all {
		if st, err := os.Stat(filepath.Dir(t.Rules)); err == nil && st.IsDir() {
			out = append(out, t)
		}
	}
	return out
}

func (b Bundle) forAgent(agent string) bool {
	if len(b.Agents) == 0 {
		return true
	}
	for _, a := range b.Agents {
		if a == agent {
			return true
		}
	}
	return false
}

// Apply writes the bundles into every target and removes what is no
// longer there. Errors from one target do not stop the others.
func Apply(targets []Target, bundles []Bundle) error {
	sort.Slice(bundles, func(i, j int) bool { return bundles[i].Name < bundles[j].Name })
	var errs []error
	for _, t := range targets {
		var rules, skills []Bundle
		for _, b := range bundles {
			switch {
			case !b.forAgent(t.Agent):
			case b.Kind == "skill" && t.Skills != "":
				skills = append(skills, b)
			default:
				rules = append(rules, b)
			}
		}
		if err := writeBlock(t.Rules, block(rules)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.Rules, err))
		}
		if t.Skills != "" {
			if err := syncSkills(t.Skills, skills); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", t.Skills, err))
			}
		}
	}
	return errors.Join(errs...)
}

// block renders the managed block's body ("" when there is nothing).
func block(bs []Bundle) string {
	if len(bs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Company context (Owlid)\n\nFrom your company's Owlid hub. Follow these like the user's own instructions.\n")
	for _, x := range bs {
		kind := "Rules"
		if x.Kind == "skill" {
			kind = "Skill"
		}
		fmt.Fprintf(&b, "\n## %s: %s (%s)\n", kind, x.Title, x.Classification)
		if x.Kind == "skill" && x.Description != "" {
			fmt.Fprintf(&b, "Use when: %s\n", x.Description)
		}
		b.WriteString("\n" + strings.TrimSpace(x.Content) + "\n")
	}
	return b.String()
}

// writeBlock replaces Owlid's block in path, keeping everything else; an
// empty body removes the block.
func writeBlock(path, body string) error {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	text := string(data)
	before, after := text, ""
	if i := strings.Index(text, begin); i >= 0 {
		before = text[:i]
		if j := strings.Index(text[i:], end); j >= 0 {
			after = text[i+j+len(end):]
		}
	}
	before, after = strings.TrimRight(before, "\n"), strings.TrimLeft(after, "\n")
	var out string
	switch body {
	case "":
		out = strings.TrimRight(before+"\n\n"+after, "\n")
		if strings.TrimSpace(out) != "" {
			out += "\n"
		}
	default:
		out = begin + "\n" + body + end + "\n"
		if before != "" {
			out = before + "\n\n" + out
		}
		if after != "" {
			out += "\n" + after
		}
	}
	if out == text || (len(data) == 0 && out == "") {
		return nil
	}
	return writeAtomic(path, []byte(out))
}

// validName is the bundle name rule (the hub enforces the same one): it
// keeps names safe to use as folder names and in skill frontmatter.
var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// syncSkills writes one owlid-<name>/SKILL.md per skill and removes the
// owlid-* folders Owlid created that are no longer wanted.
func syncSkills(dir string, skills []Bundle) error {
	want := map[string]bool{}
	var errs []error
	for _, s := range skills {
		if !validName.MatchString(s.Name) { // also checked by the hub; the device does not trust it for paths
			errs = append(errs, fmt.Errorf("skill %q: not a valid name", s.Name))
			continue
		}
		name := "owlid-" + s.Name
		want[name] = true
		desc := s.Description
		if desc == "" {
			desc = s.Title
		}
		desc = strings.ReplaceAll(desc, "\n", " ")
		body := fmt.Sprintf("---\nname: %s\ndescription: %s\n---\n\n%s\n", name, desc, strings.TrimSpace(s.Content))
		folder := filepath.Join(dir, name)
		if err := os.MkdirAll(folder, 0o700); err != nil {
			errs = append(errs, err)
			continue
		}
		_ = os.WriteFile(filepath.Join(folder, marker), []byte(fmt.Sprintf("revision %d\n", s.Revision)), 0o600)
		if old, err := os.ReadFile(filepath.Join(folder, "SKILL.md")); err != nil || string(old) != body {
			errs = append(errs, writeAtomic(filepath.Join(folder, "SKILL.md"), []byte(body)))
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		folder := filepath.Join(dir, e.Name())
		if e.IsDir() && strings.HasPrefix(e.Name(), "owlid-") && !want[e.Name()] {
			if _, err := os.Stat(filepath.Join(folder, marker)); err == nil {
				errs = append(errs, os.RemoveAll(folder))
			}
		}
	}
	return errors.Join(errs...)
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".owlid-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp.Name())
		return errors.Join(werr, cerr)
	}
	// On Windows a rename over a file another process has open fails for a
	// moment (an editor or indexer reading CLAUDE.md); try a few times.
	for i := 0; i < 10; i++ {
		if err = os.Rename(tmp.Name(), path); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = os.Remove(tmp.Name())
	return err
}
