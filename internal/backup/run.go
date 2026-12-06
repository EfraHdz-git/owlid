package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"time"
)

const (
	pieceSize  = 8 << 20  // bytes per stored chunk
	tailWindow = 64 << 10 // bytes compared to recognize an appended file
)

// RunResult says what a backup pass did.
type RunResult struct {
	Files    int   // files looked at
	Versions int   // new versions stored
	Bytes    int64 // new bytes stored (before compression)
	Errors   int
	Missing  int      // backed-up files no longer on disk
	Failed   []string // the first files that could not be backed up, with why
}

// Run backs up what changed since the last pass.
func (s *Store) Run(ctx context.Context, sources []Source) (RunResult, error) {
	start := time.Now()
	var res RunResult
	seen := map[string]bool{}
	for _, src := range sources {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		seen[src.Path] = true
		res.Files++
		n, err := s.backupOne(src)
		if err != nil {
			res.Errors++
			if len(res.Failed) < 10 {
				res.Failed = append(res.Failed, src.Path+": "+err.Error())
			}
			continue
		}
		if n > 0 {
			res.Versions++
			res.Bytes += n
		}
	}
	missing, err := s.markMissing(seen)
	res.Missing = missing
	_, _ = s.db.Exec(`INSERT INTO runs (at,files,versions,bytes,errors,took_ms) VALUES (?,?,?,?,?,?)`,
		time.Now().Unix(), res.Files, res.Versions, res.Bytes, res.Errors, time.Since(start).Milliseconds())
	return res, err
}

// backupOne stores a new version of src if it changed; it returns the new
// bytes stored (0: unchanged).
func (s *Store) backupOne(src Source) (int64, error) {
	st, err := os.Stat(src.Path)
	if err != nil {
		return 0, err
	}
	if st.Size() > maxFile {
		return 0, errors.New("file too large to back up")
	}
	var known int64
	_ = s.db.QueryRow(`SELECT mtime FROM files WHERE path=?`, src.Path).Scan(&known)
	if known == st.ModTime().UnixNano() {
		return 0, nil
	}
	last, err := s.latest(src.Path)
	if err != nil {
		return 0, err
	}
	f, err := os.Open(src.Path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()

	var v *Version
	var added []byte // the start of the new bytes, scanned for the title
	from := int64(0)
	if src.Log {
		v, added, from, err = s.logVersion(f, st.Size(), last)
	} else {
		v, added, err = s.fileVersion(f, st.Size(), last)
	}
	if err != nil {
		return 0, err
	}
	var stored int64
	if v != nil {
		v.Path, v.At = src.Path, time.Now().Unix()
		if err := s.addVersion(v); err != nil {
			return 0, err
		}
		stored = v.Size - from
	}
	return stored, s.touch(src, st, added, v != nil)
}

// logVersion copies what was appended to an append-only file (complete
// lines only), or all of it when it was rewritten.
// It also returns where the new bytes start.
func (s *Store) logVersion(f *os.File, size int64, last *Version) (*Version, []byte, int64, error) {
	h := sha256.New()
	var chunks []Chunk
	from := int64(0)
	if last != nil && size >= last.Size && last.state != nil && s.sameTail(f, last) {
		if size == last.Size {
			return nil, nil, 0, nil
		}
		if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(last.state); err != nil {
			return nil, nil, 0, err
		}
		chunks, from = append(chunks, last.Chunks...), last.Size
	}
	newChunks, n, added, err := s.putPieces(io.NewSectionReader(f, from, size-from), h, true)
	if err != nil {
		return nil, nil, 0, err
	}
	if n == 0 && from > 0 {
		return nil, nil, 0, nil // nothing complete was added yet
	}
	end := from + n
	state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return nil, nil, 0, err
	}
	tail, err := tailHash(f, end)
	if err != nil {
		return nil, nil, 0, err
	}
	v := &Version{Size: end, SHA256: hex.EncodeToString(h.Sum(nil)), Chunks: append(chunks, newChunks...), state: state, tail: tail}
	return v, added, from, nil
}

// fileVersion copies a whole file when its content changed.
func (s *Store) fileVersion(f *os.File, size int64, last *Version) (*Version, []byte, error) {
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, size)); err != nil {
		return nil, nil, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if last != nil && last.SHA256 == sum && last.Size == size {
		return nil, nil, nil // touched, not changed
	}
	h.Reset()
	chunks, n, added, err := s.putPieces(io.NewSectionReader(f, 0, size), h, false)
	if err != nil {
		return nil, nil, err
	}
	return &Version{Size: n, SHA256: hex.EncodeToString(h.Sum(nil)), Chunks: chunks}, added, nil
}

// putPieces stores r in pieces, adding them to h. With lines, a final
// incomplete line is left out (the agent is still writing it). It returns
// the start of the new bytes (up to 1 MB) for the title scan.
func (s *Store) putPieces(r io.Reader, h hash.Hash, lines bool) ([]Chunk, int64, []byte, error) {
	var chunks []Chunk
	var total int64
	var head []byte
	buf := make([]byte, pieceSize)
	var carry []byte
	for {
		k, rerr := io.ReadFull(r, buf)
		data := append(carry, buf[:k]...)
		carry = nil
		eof := errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF)
		if rerr != nil && !eof {
			return nil, 0, nil, rerr
		}
		if lines {
			// A piece ends at a line end; a line longer than a piece
			// (a big tool result) is carried on until it ends.
			cut := bytes.LastIndexByte(data, '\n') + 1
			carry = append([]byte(nil), data[cut:]...)
			data = data[:cut]
		}
		if len(data) > 0 {
			c, err := s.putObject(data)
			if err != nil {
				return nil, 0, nil, err
			}
			h.Write(data)
			chunks = append(chunks, c)
			total += int64(len(data))
			if len(head) < 1<<20 {
				head = append(head, data[:min(len(data), 1<<20-len(head))]...)
			}
		}
		if eof {
			return chunks, total, head, nil
		}
	}
}

// sameTail tells whether the file still holds what was backed up (its
// last bytes before the backed-up size are unchanged).
func (s *Store) sameTail(f *os.File, last *Version) bool {
	t, err := tailHash(f, last.Size)
	return err == nil && t == last.tail
}

func tailHash(f *os.File, end int64) (string, error) {
	from := max(end-tailWindow, 0)
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, from, end-from)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// touch records the file's details (and its title, from new content).
func (s *Store) touch(src Source, st os.FileInfo, added []byte, changed bool) error {
	now := time.Now().Unix()
	m := scanMeta(src.Agent, added)
	_, err := s.db.Exec(`INSERT INTO files (path,agent,kind,session,project,title,first_seen,last_change,missing_since,mtime)
		VALUES (?,?,?,?,?,?,?,?,0,?)
		ON CONFLICT(path) DO UPDATE SET missing_since=0, mtime=excluded.mtime,
			last_change=CASE WHEN ? THEN excluded.last_change ELSE files.last_change END,
			project=CASE WHEN files.project='' THEN excluded.project ELSE files.project END,
			title=CASE WHEN excluded.title<>'' AND (files.title='' OR ?) THEN excluded.title ELSE files.title END`,
		src.Path, src.Agent, src.Kind, src.Session, m.project, m.title, now, st.ModTime().Unix(), st.ModTime().UnixNano(), changed, m.titleFinal)
	return err
}

// markMissing flags backed-up files that are gone from disk.
func (s *Store) markMissing(seen map[string]bool) (int, error) {
	rs, err := s.db.Query(`SELECT path, missing_since FROM files`)
	if err != nil {
		return 0, err
	}
	var gone []string
	n := 0
	for rs.Next() {
		var p string
		var since int64
		if rs.Scan(&p, &since) != nil {
			continue
		}
		if !seen[p] {
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				n++
				if since == 0 {
					gone = append(gone, p)
				}
			}
		}
	}
	_ = rs.Close()
	for _, p := range gone {
		_, _ = s.db.Exec(`UPDATE files SET missing_since=?, mtime=0 WHERE path=?`, time.Now().Unix(), p)
	}
	return n, nil
}
