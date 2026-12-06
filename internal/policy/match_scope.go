package policy

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Directories a recursive read check does not descend into: large,
// generated or version-control trees where secrets files do not live.
var scopeSkipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, "dist": true, "build": true, "target": true, ".next": true, ".cache": true,
}

// Bounds keep the on-disk check fast enough for the hook's hot path.
const (
	scopeMaxDepth   = 4
	scopeMaxEntries = 20000
)

// scopeHits reports whether a recursive read can reach a file matching the
// rule's path patterns. Unlike every other check this one looks at the
// file system: the policy cannot know a directory's contents statically.
func (e *env) scopeHits(m *Matcher, c *Command, restrictive bool) (ok, uncertain bool) {
	for _, root := range c.ReadRoots {
		if e.treeHas(m, e.resolve(root)) {
			return true, false
		}
	}
	// A wildcard with no run-time parts reads what it expands to now. Go's
	// "*" also matches dot files (the shell's does not), so this errs
	// towards finding a secrets file, never away from it.
	for _, g := range c.ReadGlobs {
		matches, err := filepath.Glob(filepath.FromSlash(e.resolve(g)))
		if err != nil {
			if restrictive {
				return true, true
			}
			continue
		}
		for _, m2 := range matches {
			if e.treeHas(m, filepath.ToSlash(m2)) {
				return true, false
			}
		}
	}
	if restrictive && c.ReadsUnknown {
		return true, true
	}
	return false, false
}

func (e *env) treeHas(m *Matcher, root string) bool {
	info, err := os.Stat(filepath.FromSlash(root))
	if err != nil {
		return false
	}
	if !info.IsDir() {
		return e.pathMatches(m, root)
	}
	found, seen := false, 0
	native := filepath.FromSlash(root)
	_ = filepath.WalkDir(native, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		seen++
		if seen > scopeMaxEntries {
			return fs.SkipAll
		}
		if d.IsDir() {
			if p == native {
				return nil
			}
			rel, _ := filepath.Rel(native, p)
			if scopeSkipDirs[d.Name()] || strings.Count(filepath.ToSlash(rel), "/") >= scopeMaxDepth {
				return fs.SkipDir
			}
			return nil
		}
		if e.pathMatches(m, filepath.ToSlash(p)) {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}
