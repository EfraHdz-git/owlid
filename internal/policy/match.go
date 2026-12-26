package policy

import (
	"path"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/EfraHdz-git/owlid/internal/event"
)

// env carries what path matching needs to know about the call.
type env struct {
	cwd             string // slash-separated, cleaned
	home            string // slash-separated, cleaned
	caseInsensitive bool   // Windows file systems
}

// matchesCall applies a rule to a non-shell tool call as a whole. A path
// with wildcards (a Grep glob such as ".env*") can only possibly match: it
// never allows, and turns a deny into an escalation, as for shell words.
func (r *Rule) matchesCall(tc *event.ToolCall, e *env) (ok, uncertain bool) {
	m := &r.Match
	if m.Command != nil || m.Recursive || !kindOK(m.Kind, tc.Kind) || !toolOK(m.Tool, tc.Tool) || !principalOK(m, tc.Principal) {
		return false, false
	}
	argHit, argOdd := argsOK(m.Args, tc.Input, r.Decision != Allow)
	if !argHit {
		return false, false
	}
	ok, uncertain = r.matchesPaths(tc, e)
	if ok && !uncertain && !e.contentHit(m, tc.Normalized.Paths) {
		return false, false
	}
	return ok, uncertain || (ok && argOdd)
}

// matchesPaths applies the path conditions of a non-shell call.
func (r *Rule) matchesPaths(tc *event.ToolCall, e *env) (ok, uncertain bool) {
	m := &r.Match
	paths := tc.Normalized.Paths
	if m.OutsideCwd {
		return slices.ContainsFunc(paths, func(p string) bool {
			return e.outsideCwd(p) && (len(m.Path) == 0 || e.pathMatches(m, p))
		}), false
	}
	if len(m.Path) == 0 {
		return true, false
	}
	exact := slices.ContainsFunc(paths, func(p string) bool { return !hasWildcard(p) && e.pathMatches(m, p) })
	if exact {
		return true, false
	}
	maybe := r.Decision != Allow && slices.ContainsFunc(paths, func(p string) bool {
		return hasWildcard(p) && e.globMayMatch(m, PathGlob{Pattern: p, MatchesDot: true})
	})
	return maybe, maybe
}

func hasWildcard(p string) bool { return strings.ContainsAny(p, "*?[") }

// matchesCommand applies a rule to one simple command of a shell call.
// uncertain is true when only a wildcard or run-time path may match a path
// pattern: such a match never allows, and a deny becomes an escalation.
func (r *Rule) matchesCommand(tc *event.ToolCall, c *Command, e *env) (ok, uncertain bool) {
	m := &r.Match
	if len(m.Args) > 0 || !kindOK(m.Kind, event.KindShell) || !toolOK(m.Tool, tc.Tool) || !principalOK(m, tc.Principal) {
		return false, false
	}
	if m.SkipReads && readOnly(c) {
		return false, false
	}
	if c.RedirectOnly && (m.Command != nil || (len(m.Path) == 0 && !m.OutsideCwd)) {
		return false, false // redirect targets only answer path and write rules
	}
	if m.Command != nil && !m.Command.matches(c, r.Decision) {
		return false, false
	}
	restrictive := r.Decision != Allow
	if m.OutsideCwd { // write targets only: reading outside the project is fine
		hit := slices.ContainsFunc(c.Writes, func(p string) bool {
			return e.outsideCwd(p) && (len(m.Path) == 0 || e.pathMatches(m, p))
		})
		if hit {
			return true, false
		}
		return restrictive && c.WritesUnknown, restrictive && c.WritesUnknown
	}
	if m.Recursive {
		return e.scopeHits(m, c, restrictive)
	}
	paths := c.Paths
	if m.Command == nil { // a credential is still a path the command uses
		paths = append(slices.Clip(paths), c.Credentials...)
	}
	if len(m.Path) == 0 || slices.ContainsFunc(paths, func(p string) bool { return e.pathMatches(m, p) }) {
		if len(m.Path) > 0 && !e.contentHit(m, paths) {
			return false, false
		}
		return true, false
	}
	if r.Decision != Allow {
		for _, g := range c.Globs {
			if !e.globMayMatch(m, g) {
				continue
			}
			// The wildcard could name a protected file. If it is plain text,
			// look at what it names now: a real protected file is a hit, none
			// at all is no match (".json" files are not "credentials.json").
			if hit, known := e.globExpandsTo(m, g); known {
				if hit {
					return true, false
				}
				continue
			}
			return true, true
		}
	}
	return false, false
}

func kindOK(kinds []event.Kind, k event.Kind) bool {
	return len(kinds) == 0 || slices.Contains(kinds, k)
}

// toolOK matches a tool name exactly, or by glob when the pattern has one
// (MCP servers expose many tools: "mcp__github__get_*").
func toolOK(tools []string, t string) bool {
	if len(tools) == 0 || slices.Contains(tools, t) {
		return true
	}
	return slices.ContainsFunc(tools, func(p string) bool {
		ok, _ := path.Match(p, t)
		return hasWildcard(p) && ok
	})
}

// pathMatches tests p against the rule's path and path_not patterns.
// Patterns without a slash match the base name; others match the full path.
func (e *env) pathMatches(m *Matcher, p string) bool {
	full := e.resolve(p)
	return e.anyPattern(m.Path, full) && !e.anyPattern(m.PathNot, full)
}

func (e *env) anyPattern(patterns []string, full string) bool {
	base := path.Base(full)
	for _, pat := range patterns {
		target := base
		switch {
		case strings.HasPrefix(pat, "**/"):
			target = strings.TrimPrefix(full, "/") // "**/x" matches at any depth
		case strings.Contains(pat, "/"):
			pat, target = e.resolve(pat), full
		}
		if e.caseInsensitive {
			pat, target = strings.ToLower(pat), strings.ToLower(target)
		}
		if ok, err := doublestar.Match(pat, target); err == nil && ok {
			return true
		}
	}
	return false
}

func (e *env) outsideCwd(p string) bool {
	if e.cwd == "" {
		return false
	}
	full, cwd := e.resolve(p), e.cwd
	if e.caseInsensitive {
		full, cwd = strings.ToLower(full), strings.ToLower(cwd)
	}
	return full != cwd && !strings.HasPrefix(full, strings.TrimSuffix(cwd, "/")+"/")
}

// resolve expands "~", makes p absolute against cwd and cleans it.
func (e *env) resolve(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		p = e.home + p[1:]
	case !isAbs(p) && e.cwd != "":
		p = e.cwd + "/" + p
	}
	return path.Clean(p)
}

func isAbs(p string) bool {
	return strings.HasPrefix(p, "/") || len(p) >= 2 && p[1] == ':'
}

func slashClean(p string) string {
	if p == "" {
		return ""
	}
	return path.Clean(strings.ReplaceAll(p, `\`, "/"))
}
