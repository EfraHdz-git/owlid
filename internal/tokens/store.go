package tokens

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// Store keeps every model call counted on this machine (one row per call
// id, so a call logged several times, or a file read again, counts once)
// and how far each agent file has been read.
type Store struct {
	db *sql.DB
}

const schema = `CREATE TABLE IF NOT EXISTS calls (agent TEXT NOT NULL, id TEXT NOT NULL, session TEXT NOT NULL, project TEXT NOT NULL,
	model TEXT NOT NULL, day TEXT NOT NULL, at INTEGER NOT NULL, prompt INTEGER NOT NULL, input INTEGER NOT NULL, cache_read INTEGER NOT NULL,
	cache_write_5m INTEGER NOT NULL, cache_write_1h INTEGER NOT NULL, output INTEGER NOT NULL, reasoning INTEGER NOT NULL, PRIMARY KEY (agent, id));
CREATE INDEX IF NOT EXISTS calls_day ON calls(day);
CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, offset INTEGER NOT NULL, size INTEGER NOT NULL, mtime INTEGER NOT NULL, state TEXT NOT NULL DEFAULT '');`

// Open opens (or creates) the store at path.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the store.
func (s *Store) Close() error { return s.db.Close() }

// add records calls in one transaction; it returns how many were new.
func (s *Store) add(ctx context.Context, tx *sql.Tx, calls []Call) (int, error) {
	// A Codex session with per-response records is counted from them only:
	// its running totals (written alongside) are dropped, here and in
	// what earlier reads stored.
	recorded := map[string]bool{}
	for _, c := range calls {
		if c.Agent == "codex" && !strings.HasPrefix(c.ID, TokenCountPrefix) && !recorded[c.Session] {
			recorded[c.Session] = true
			if _, err := tx.ExecContext(ctx, `DELETE FROM calls WHERE agent='codex' AND session=? AND id LIKE 'tc:%'`, c.Session); err != nil {
				return 0, err
			}
		}
	}
	n := 0
	for _, c := range calls {
		if c.Agent == "codex" && strings.HasPrefix(c.ID, TokenCountPrefix) {
			if recorded[c.Session] {
				continue
			}
			var one int
			if tx.QueryRowContext(ctx, `SELECT 1 FROM calls WHERE agent='codex' AND session=? AND id NOT LIKE 'tc:%' LIMIT 1`, c.Session).Scan(&one) == nil {
				continue
			}
		}
		at := c.Time
		if at.IsZero() {
			at = time.Now()
		}
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO calls (agent,id,session,project,model,day,at,prompt,input,cache_read,cache_write_5m,cache_write_1h,output,reasoning)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, c.Agent, c.ID, c.Session, c.Project, c.Model, at.UTC().Format("2006-01-02"), at.Unix(), c.Prompt(),
			c.Input, c.CacheRead, c.CacheWrite5m, c.CacheWrite1h, c.Output, c.Reasoning)
		if err != nil {
			return n, err
		}
		if k, _ := res.RowsAffected(); k > 0 {
			n++
		}
	}
	return n, nil
}

type fileMark struct {
	Offset, Size, MTime int64
	State               string
}

func (s *Store) mark(ctx context.Context, path string) (fileMark, bool) {
	var m fileMark
	err := s.db.QueryRowContext(ctx, `SELECT offset,size,mtime,state FROM files WHERE path=?`, path).Scan(&m.Offset, &m.Size, &m.MTime, &m.State)
	return m, err == nil
}

// Row is one group of calls with their totals.
type Row struct {
	Key      string `json:"key"`
	Day      string `json:"day,omitempty"`
	Agent    string `json:"agent,omitempty"`
	Model    string `json:"model,omitempty"`
	Project  string `json:"project,omitempty"`
	Tier     string `json:"tier,omitempty"`
	Sessions int64  `json:"sessions"`
	Totals
}

// Daily sums the calls since from by day, agent, model, project and price
// tier (what the hub receives: numbers and names only). Project is the
// repository's name, never the full path.
func (s *Store) Daily(ctx context.Context, from time.Time, prices Prices) ([]Row, error) {
	rs, err := s.db.QueryContext(ctx, `SELECT day,agent,model,project,session,prompt,input,cache_read,cache_write_5m,cache_write_1h,output,reasoning
		FROM calls WHERE day >= ? ORDER BY day`, from.UTC().Format("2006-01-02"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rs.Close() }()
	type key struct{ day, agent, model, project, tier string }
	rows := map[key]*Row{}
	sessions := map[key]map[string]bool{}
	var order []key
	for rs.Next() {
		var k key
		var session string
		var prompt int64
		var t Totals
		if err := rs.Scan(&k.day, &k.agent, &k.model, &k.project, &session, &prompt, &t.Input, &t.CacheRead, &t.CacheWrite5m, &t.CacheWrite1h, &t.Output, &t.Reasoning); err != nil {
			return nil, err
		}
		k.project = ProjectName(k.project)
		if pr, ok := prices.Lookup(k.model); ok {
			k.tier = pr.Tier(prompt)
		}
		r := rows[k]
		if r == nil {
			r = &Row{Day: k.day, Agent: k.agent, Model: k.model, Project: k.project, Tier: k.tier}
			rows[k], sessions[k] = r, map[string]bool{}
			order = append(order, k)
		}
		t.Calls = 1
		r.Add(t)
		sessions[k][session] = true
	}
	out := make([]Row, 0, len(order))
	for _, k := range order {
		r := rows[k]
		r.Sessions = int64(len(sessions[k]))
		out = append(out, *r)
	}
	return out, rs.Err()
}

// Prune forgets calls older than keep (the hub keeps the daily sums).
func (s *Store) Prune(ctx context.Context, keep time.Duration) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM calls WHERE at < ?`, time.Now().Add(-keep).Unix())
	return err
}
