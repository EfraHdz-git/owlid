package policy

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// Content checks and read-only commands: reading an agent's settings is
// not tampering, but a settings file can hold MCP servers' tokens, so a
// read is checked against the file's content (content_any).

// readOnlyPrograms only read the files they are given (no -i, no output
// file of their own). Writes through redirects are seen separately.
var readOnlyPrograms = map[string]bool{
	"cat": true, "head": true, "tail": true, "less": true, "more": true, "grep": true, "egrep": true, "fgrep": true,
	"rg": true, "ag": true, "ls": true, "stat": true, "wc": true, "file": true, "diff": true, "jq": true, "yq": true,
	"type": true, "Get-Content": true, "gc": true, "Select-String": true, "sls": true, "Get-Item": true,
	"Get-ChildItem": true, "dir": true, "test": true, "[": true, "cmp": true, "md5sum": true, "sha256sum": true,
	"sha1sum": true, "shasum": true,
	// PowerShell cmdlets the analyzer does not translate keep their name.
	"get-filehash": true, "test-path": true, "resolve-path": true, "get-item": true, "get-itemproperty": true,
	"get-childitem": true, "select-string": true, "get-acl": true, "format-table": true, "format-list": true,
	"select-object": true, "measure-object": true, "sort-object": true, "where-object": true, "write-output": true,
	"out-string": true, "convertfrom-json": true, "get-date": true, "get-process": true,
}

// readOnly reports whether a command only reads.
func readOnly(c *Command) bool {
	return readOnlyPrograms[c.Program] && len(c.Writes) == 0 && !c.WritesUnknown && c.Opaque == ""
}

// contentMaxBytes bounds how much of a file a content check reads.
const contentMaxBytes = 1 << 20

var contentRes sync.Map // pattern -> *regexp.Regexp

func contentRe(p string) *regexp.Regexp {
	if re, ok := contentRes.Load(p); ok {
		return re.(*regexp.Regexp)
	}
	re := regexp.MustCompile("(?i)" + p) // validated when the policy loads
	contentRes.Store(p, re)
	return re
}

// contentHit reports whether any of paths that the matcher's path patterns
// match holds one of its content patterns. A file that exists but cannot be
// read counts; one that does not exist has nothing to expose.
func (e *env) contentHit(m *Matcher, paths []string) bool {
	if len(m.ContentAny) == 0 {
		return true
	}
	for _, p := range paths {
		if !e.pathMatches(m, p) {
			continue
		}
		f, err := os.Open(filepath.FromSlash(e.resolve(p)))
		if os.IsNotExist(err) {
			continue // nothing there to expose
		}
		if err != nil {
			return true // there but unreadable: assume the worst
		}
		data, err := io.ReadAll(io.LimitReader(f, contentMaxBytes))
		_ = f.Close()
		if err != nil {
			return true
		}
		for _, pat := range m.ContentAny {
			if contentRe(pat).Match(data) {
				return true
			}
		}
	}
	return false
}
