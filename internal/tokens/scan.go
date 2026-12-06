package tokens

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/paths"
	"github.com/EfraHdz-git/owlid/internal/stats"
)

// Source is an agent file with usage in it.
type Source struct {
	Agent string // claude-code, codex
	Path  string
}

// Sources lists the usage files under home: Claude Code transcripts (and
// their subagents') and Codex session files.
func Sources(home string) []Source {
	var out []Source
	claude := filepath.Join(home, ".claude", "projects")
	_ = filepath.WalkDir(claude, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() && strings.HasSuffix(p, ".jsonl") {
			out = append(out, Source{Agent: "claude-code", Path: p})
		}
		return nil
	})
	codex := os.Getenv("CODEX_HOME")
	if codex == "" {
		codex = filepath.Join(home, ".codex")
	}
	_ = filepath.WalkDir(filepath.Join(codex, "sessions"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() && strings.HasSuffix(p, ".jsonl") {
			out = append(out, Source{Agent: "codex", Path: p})
		}
		return nil
	})
	return out
}

// ScanResult says what a scan read.
type ScanResult struct {
	Files int // files with new data
	Calls int // calls not seen before
}

// Scan reads what is new in every source and records its calls. A file
// that shrank (rewritten) is read again from the start; calls already
// counted are recognized by id.
func (s *Store) Scan(ctx context.Context, sources []Source) (ScanResult, error) {
	var res ScanResult
	for _, src := range sources {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		n, read, err := s.scanFile(ctx, src)
		if err != nil {
			continue // a file being replaced or locked is read next round
		}
		if read {
			res.Files++
		}
		res.Calls += n
	}
	return res, nil
}

func (s *Store) scanFile(ctx context.Context, src Source) (int, bool, error) {
	st, err := os.Stat(src.Path)
	if err != nil {
		return 0, false, err
	}
	m, _ := s.mark(ctx, src.Path)
	if st.Size() == m.Size && st.ModTime().UnixNano() == m.MTime {
		return 0, false, nil
	}
	if st.Size() < m.Offset {
		m = fileMark{} // rewritten: read it all again
	}
	f, err := os.Open(src.Path)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(m.Offset, io.SeekStart); err != nil {
		return 0, false, err
	}
	var calls []Call
	emit := func(c Call) { calls = append(calls, c) }
	var used int64
	state := m.State
	switch src.Agent {
	case "codex":
		var cs CodexState
		_ = json.Unmarshal([]byte(m.State), &cs)
		used, err = ParseCodex(f, &cs, emit)
		b, _ := json.Marshal(cs)
		state = string(b)
	default:
		used, err = ParseClaude(f, emit)
	}
	if err != nil {
		return 0, false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	n, err := s.add(ctx, tx, calls)
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO files (path,offset,size,mtime,state) VALUES (?,?,?,?,?)
			ON CONFLICT(path) DO UPDATE SET offset=excluded.offset, size=excluded.size, mtime=excluded.mtime, state=excluded.state`,
			src.Path, m.Offset+used, st.Size(), st.ModTime().UnixNano(), state)
	}
	if err != nil {
		_ = tx.Rollback()
		return 0, false, err
	}
	return n, true, tx.Commit()
}

// ProjectName names the repository a folder belongs to, the way reports
// name it (the repository's folder), never the full path.
func ProjectName(cwd string) string {
	if cwd == "" {
		return "(unknown)"
	}
	return stats.RepoName(event.ToolCall{Cwd: cwd, Repo: &event.Repo{Root: paths.RepoRoot(cwd)}})
}
