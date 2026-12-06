package backup

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// objectGrace protects new objects from collection: a backup pass stores
// its objects before it records the version that uses them.
const objectGrace = time.Hour

// PruneResult says what a prune removed.
type PruneResult struct {
	Versions int
	Objects  int
	Freed    int64
}

// Prune drops old versions and the objects nothing uses any more. A file's
// newest version is always kept (also for files gone from disk: that is
// what a restore needs). Within keepDays every version is kept, except that
// a conversation keeps one per day; older versions are dropped.
func (s *Store) Prune(keepDays int, now time.Time) (PruneResult, error) {
	var res PruneResult
	cutoff := now.AddDate(0, 0, -keepDays).Unix()
	rs, err := s.db.Query(`SELECT v.id, v.path, v.at, f.kind FROM versions v JOIN files f ON f.path=v.path ORDER BY v.path, v.id DESC`)
	if err != nil {
		return res, err
	}
	var drop []int64
	var path string
	days := map[string]bool{}
	for rs.Next() {
		var id, at int64
		var p, kind string
		if rs.Scan(&id, &p, &at, &kind) != nil {
			continue
		}
		if p != path { // the newest version of the next file: kept
			path, days = p, map[string]bool{time.Unix(at, 0).Format(time.DateOnly): true}
			continue
		}
		day := time.Unix(at, 0).Format(time.DateOnly)
		switch {
		case at < cutoff:
			drop = append(drop, id)
		case kind == KindConversation && days[day]:
			drop = append(drop, id) // a later version of the same day holds all of it
		}
		days[day] = true
	}
	_ = rs.Close()
	for _, id := range drop {
		if _, err := s.db.Exec(`DELETE FROM versions WHERE id=?`, id); err != nil {
			return res, err
		}
		res.Versions++
	}
	res.Objects, res.Freed, err = s.collect(now)
	return res, err
}

// collect deletes objects no version uses.
func (s *Store) collect(now time.Time) (int, int64, error) {
	used, err := s.usedObjects()
	if err != nil {
		return 0, 0, err
	}
	n, freed := 0, int64(0)
	err = filepath.WalkDir(filepath.Join(s.dir, "objects"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil || now.Sub(info.ModTime()) < objectGrace {
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(name, ".gz") && used[strings.TrimSuffix(name, ".gz")] {
			return nil
		}
		if os.Remove(p) == nil {
			n++
			freed += info.Size()
		}
		return nil
	})
	return n, freed, err
}

func (s *Store) usedObjects() (map[string]bool, error) {
	rs, err := s.db.Query(`SELECT chunks FROM versions`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rs.Close() }()
	used := map[string]bool{}
	for rs.Next() {
		var raw string
		var cs []Chunk
		if rs.Scan(&raw) != nil || json.Unmarshal([]byte(raw), &cs) != nil {
			continue
		}
		for _, c := range cs {
			used[c.Hash] = true
		}
	}
	return used, rs.Err()
}

func (s *Store) objectBytes() int64 {
	var n int64
	_ = filepath.WalkDir(filepath.Join(s.dir, "objects"), func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// Problem is a backed-up file that could not be read back.
type Problem struct {
	Path    string
	Version int64
	Err     string
}

// Verify reads back every stored object and the newest version of every
// file, checking each against its recorded SHA-256.
func (s *Store) Verify() (checked int, problems []Problem, err error) {
	es, err := s.List("")
	if err != nil {
		return 0, nil, err
	}
	bad := map[string]string{} // object hash -> error
	good := map[string]bool{}
	for _, e := range es {
		vs, err := s.versions(e.Path, 0)
		if err != nil {
			return checked, problems, err
		}
		for i, v := range vs {
			var verr error
			for _, c := range v.Chunks {
				if good[c.Hash] {
					continue
				}
				if msg, ok := bad[c.Hash]; ok {
					verr = errString(msg)
					break
				}
				if _, err := s.readObject(c); err != nil {
					bad[c.Hash] = err.Error()
					verr = err
					break
				}
				good[c.Hash] = true
			}
			if verr == nil && i == 0 {
				_, verr = s.Content(v) // the whole file adds up
			}
			checked++
			if verr != nil {
				problems = append(problems, Problem{Path: e.Path, Version: v.ID, Err: verr.Error()})
			}
		}
	}
	return checked, problems, nil
}

type errString string

func (e errString) Error() string { return string(e) }
