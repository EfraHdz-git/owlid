package backup

import (
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// Store is a backup folder: objects/ (gzip, named by the SHA-256 of their
// uncompressed bytes, so identical content is kept once) and index.db.
type Store struct {
	dir string
	db  *sql.DB
}

const schema = `CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, agent TEXT NOT NULL, kind TEXT NOT NULL, session TEXT NOT NULL,
	project TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '', first_seen INTEGER NOT NULL, last_change INTEGER NOT NULL,
	missing_since INTEGER NOT NULL DEFAULT 0, mtime INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS files_session ON files(session);
CREATE TABLE IF NOT EXISTS versions (id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT NOT NULL, at INTEGER NOT NULL, size INTEGER NOT NULL,
	sha256 TEXT NOT NULL, chunks TEXT NOT NULL, state BLOB, tail TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS versions_path ON versions(path, id);
CREATE TABLE IF NOT EXISTS runs (at INTEGER NOT NULL, files INTEGER NOT NULL, versions INTEGER NOT NULL, bytes INTEGER NOT NULL, errors INTEGER NOT NULL, took_ms INTEGER NOT NULL);`

// Open opens (or creates) the backup folder.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "objects"), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dir, "index.db"))+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{dir: dir, db: db}, nil
}

// Close closes the index.
func (s *Store) Close() error { return s.db.Close() }

// Dir is the backup folder.
func (s *Store) Dir() string { return s.dir }

// Chunk is a piece of a version: the SHA-256 and length of its bytes.
type Chunk struct {
	Hash string `json:"h"`
	Size int64  `json:"n"`
}

// Version is one backed-up state of a file: its bytes are its chunks in order.
type Version struct {
	ID     int64
	Path   string
	At     int64 // unix seconds
	Size   int64
	SHA256 string
	Chunks []Chunk
	state  []byte // the SHA-256 state after Size bytes (append-only files)
	tail   string // SHA-256 of the last tailWindow bytes before Size
}

func (s *Store) objectPath(hash string) string {
	return filepath.Join(s.dir, "objects", hash[:2], hash+".gz")
}

// putObject stores data once (a crash leaves either nothing or the whole object).
func (s *Store) putObject(data []byte) (Chunk, error) {
	sum := sha256.Sum256(data)
	c := Chunk{Hash: hex.EncodeToString(sum[:]), Size: int64(len(data))}
	p := s.objectPath(c.Hash)
	if _, err := os.Stat(p); err == nil {
		return c, nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return c, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return c, err
	}
	zw, _ := gzip.NewWriterLevel(tmp, gzip.BestSpeed)
	_, werr := zw.Write(data)
	cerr := zw.Close()
	serr := tmp.Sync()
	ferr := tmp.Close()
	if err := errors.Join(werr, cerr, serr, ferr); err != nil {
		_ = os.Remove(tmp.Name())
		return c, err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		_ = os.Remove(tmp.Name())
		if _, serr := os.Stat(p); serr == nil {
			return c, nil // stored meanwhile by another run
		}
		return c, err
	}
	return c, nil
}

// readObject returns an object's bytes, checked against its name.
func (s *Store) readObject(c Chunk) ([]byte, error) {
	f, err := os.Open(s.objectPath(c.Hash))
	if err != nil {
		return nil, fmt.Errorf("backup object %s is missing: %w", c.Hash[:12], err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("backup object %s is damaged: %w", c.Hash[:12], err)
	}
	data, err := io.ReadAll(io.LimitReader(zr, c.Size+1))
	if err != nil {
		return nil, fmt.Errorf("backup object %s is damaged: %w", c.Hash[:12], err)
	}
	sum := sha256.Sum256(data)
	if int64(len(data)) != c.Size || hex.EncodeToString(sum[:]) != c.Hash {
		return nil, fmt.Errorf("backup object %s does not match its checksum", c.Hash[:12])
	}
	return data, nil
}

// latest returns a file's newest version (nil if none).
func (s *Store) latest(path string) (*Version, error) {
	vs, err := s.versions(path, 1)
	if err != nil || len(vs) == 0 {
		return nil, err
	}
	return &vs[0], nil
}

// versions lists a file's versions, newest first (limit 0: all).
func (s *Store) versions(path string, limit int) ([]Version, error) {
	q := `SELECT id,path,at,size,sha256,chunks,state,tail FROM versions WHERE path=? ORDER BY id DESC`
	args := []any{path}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rs, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rs.Close() }()
	var out []Version
	for rs.Next() {
		var v Version
		var chunks string
		if err := rs.Scan(&v.ID, &v.Path, &v.At, &v.Size, &v.SHA256, &chunks, &v.state, &v.tail); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(chunks), &v.Chunks); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rs.Err()
}

func (s *Store) addVersion(v *Version) error {
	chunks, _ := json.Marshal(v.Chunks)
	res, err := s.db.Exec(`INSERT INTO versions (path,at,size,sha256,chunks,state,tail) VALUES (?,?,?,?,?,?,?)`,
		v.Path, v.At, v.Size, v.SHA256, string(chunks), v.state, v.tail)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}

// Content returns a version's bytes, verified chunk by chunk and as a whole.
func (s *Store) Content(v Version) ([]byte, error) {
	out := make([]byte, 0, v.Size)
	for _, c := range v.Chunks {
		data, err := s.readObject(c)
		if err != nil {
			return nil, err
		}
		out = append(out, data...)
	}
	sum := sha256.Sum256(out)
	if int64(len(out)) != v.Size || hex.EncodeToString(sum[:]) != v.SHA256 {
		return nil, fmt.Errorf("the backup of %s does not add up to the recorded checksum", filepath.Base(v.Path))
	}
	return out, nil
}
