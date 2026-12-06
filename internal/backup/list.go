package backup

import (
	"database/sql"
	"fmt"
	"strings"
)

// Entry is a backed-up file and what is known about it.
type Entry struct {
	Path         string
	Agent        string
	Kind         string
	Session      string
	Project      string // the folder the conversation ran in
	Title        string
	FirstSeen    int64
	LastChange   int64
	MissingSince int64 // when it was found gone from disk (0: present)
	Versions     int
	Size         int64 // of the newest version
}

// Source is the file as a backup source.
func (e Entry) Source() Source {
	return Source{Path: e.Path, Agent: e.Agent, Kind: e.Kind, Session: e.Session,
		Log: e.Kind == KindConversation || (e.Kind == KindPart && strings.HasSuffix(e.Path, ".jsonl"))}
}

const entryCols = `f.path,f.agent,f.kind,f.session,f.project,f.title,f.first_seen,f.last_change,f.missing_since,
	(SELECT COUNT(*) FROM versions v WHERE v.path=f.path),
	COALESCE((SELECT size FROM versions v WHERE v.path=f.path ORDER BY id DESC LIMIT 1),0)`

func scanEntries(rs *sql.Rows, err error) ([]Entry, error) {
	if err != nil {
		return nil, err
	}
	defer func() { _ = rs.Close() }()
	var out []Entry
	for rs.Next() {
		var e Entry
		if err := rs.Scan(&e.Path, &e.Agent, &e.Kind, &e.Session, &e.Project, &e.Title, &e.FirstSeen, &e.LastChange,
			&e.MissingSince, &e.Versions, &e.Size); err != nil {
			return nil, err
		}
		if e.Versions > 0 {
			out = append(out, e)
		}
	}
	return out, rs.Err()
}

// List returns backed-up files of a kind ("" for all), most recently changed first.
func (s *Store) List(kind string) ([]Entry, error) {
	q := `SELECT ` + entryCols + ` FROM files f`
	var args []any
	if kind != "" {
		q += ` WHERE f.kind=?`
		args = append(args, kind)
	}
	q += ` ORDER BY f.last_change DESC, f.path`
	return scanEntries(s.db.Query(q, args...))
}

// Session returns a conversation's files (the log first, then its parts).
// id may be a unique prefix of the session id.
func (s *Store) Session(id string) ([]Entry, error) {
	id = strings.TrimSpace(id)
	if len(id) < 6 {
		return nil, fmt.Errorf("give at least 6 characters of the conversation id")
	}
	rs, err := s.db.Query(`SELECT DISTINCT session FROM files WHERE kind=? AND session LIKE ? ESCAPE '\'`,
		KindConversation, likePrefix(id))
	if err != nil {
		return nil, err
	}
	var ids []string
	for rs.Next() {
		var sid string
		if rs.Scan(&sid) == nil {
			ids = append(ids, sid)
		}
	}
	_ = rs.Close()
	switch {
	case len(ids) == 0:
		return nil, fmt.Errorf("no backed-up conversation %q (see owlid backup list)", id)
	case len(ids) > 1:
		return nil, fmt.Errorf("%q matches %d conversations: give more of the id", id, len(ids))
	}
	return scanEntries(s.db.Query(`SELECT `+entryCols+` FROM files f WHERE f.session=?
		ORDER BY CASE f.kind WHEN 'conversation' THEN 0 ELSE 1 END, f.path`, ids[0]))
}

// File returns one backed-up file by its path.
func (s *Store) File(path string) (*Entry, error) {
	es, err := scanEntries(s.db.Query(`SELECT `+entryCols+` FROM files f WHERE f.path=?`, path))
	if err != nil {
		return nil, err
	}
	if len(es) == 0 {
		return nil, fmt.Errorf("no backup of %s", path)
	}
	return &es[0], nil
}

// Versions lists a file's versions, newest first.
func (s *Store) Versions(path string) ([]Version, error) { return s.versions(path, 0) }

func likePrefix(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s) + "%"
}

// Status sums up the backup folder.
type Status struct {
	Files, Conversations, Missing int
	Versions                      int
	Stored                        int64 // bytes on disk (compressed objects)
	LastRun                       int64
	LastErrors                    int
}

// Status reports what the backup folder holds.
func (s *Store) Status() (Status, error) {
	var st Status
	err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(kind='conversation'),0), COALESCE(SUM(missing_since>0),0) FROM files
		WHERE EXISTS (SELECT 1 FROM versions v WHERE v.path=files.path)`).Scan(&st.Files, &st.Conversations, &st.Missing)
	if err != nil {
		return st, err
	}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM versions`).Scan(&st.Versions)
	_ = s.db.QueryRow(`SELECT at, errors FROM runs ORDER BY at DESC LIMIT 1`).Scan(&st.LastRun, &st.LastErrors)
	st.Stored = s.objectBytes()
	return st, nil
}
