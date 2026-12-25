package policy

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Expanding a wildcard on disk settles whether it names a protected file,
// instead of guessing from the two patterns: "web/tools/*.json" may match
// "credentials.json" in principle, but if the folder holds no such file the
// command reads none. Only plain wildcards are expanded (no run-time parts),
// dot files are included (bash's "*" skips them, so this errs towards
// finding a secret), and names compare without case where the file system
// does. Anything that cannot be listed in full, including a folder that does
// not exist, stays uncertain.

// expandMaxEntries bounds the directory entries read for one wildcard.
const expandMaxEntries = 5000

// globExpandsTo reports whether g names a protected file now (hit), and
// whether that could be known (known is false: treat the wildcard as a
// possible match, as before).
func (e *env) globExpandsTo(m *Matcher, g PathGlob) (hit, known bool) {
	if !g.Static {
		return false, false
	}
	full := e.resolve(g.Pattern)
	if !strings.HasPrefix(full, "/") && !hasDrive(full) {
		return false, false // relative without a working directory
	}
	matches, ok := e.expand(full)
	if !ok {
		return false, false
	}
	for _, p := range matches {
		if e.pathMatches(m, p) {
			return true, true
		}
	}
	return false, true
}

func hasDrive(p string) bool { return len(p) >= 2 && p[1] == ':' }

// expand lists the paths a slash-separated wildcard names, segment by
// segment. ok is false when a directory cannot be read or the bound is hit.
func (e *env) expand(full string) (out []string, ok bool) {
	root, rest := "/", strings.TrimPrefix(full, "/")
	if hasDrive(full) {
		root, rest = full[:2]+"/", strings.TrimPrefix(full[2:], "/")
	}
	paths := []string{root}
	budget := expandMaxEntries
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" {
			continue
		}
		var next []string
		for _, dir := range paths {
			if !strings.ContainsAny(seg, "*?[") {
				p := path.Join(dir, seg)
				if _, err := os.Lstat(filepath.FromSlash(p)); err != nil {
					return nil, false // a folder that is not there cannot be checked
				}
				next = append(next, p)
				continue
			}
			entries, err := os.ReadDir(filepath.FromSlash(dir))
			if err != nil {
				return nil, false
			}
			if budget -= len(entries); budget < 0 {
				return nil, false
			}
			pat := seg
			if e.caseInsensitive {
				pat = strings.ToLower(pat)
			}
			for _, d := range entries {
				name := d.Name()
				if e.caseInsensitive {
					name = strings.ToLower(name)
				}
				if ok, err := path.Match(pat, name); err != nil {
					return nil, false
				} else if ok {
					next = append(next, path.Join(dir, d.Name()))
				}
			}
		}
		paths = next
	}
	return paths, true
}
