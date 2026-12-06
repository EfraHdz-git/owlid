package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RestoreOptions control a restore.
type RestoreOptions struct {
	At    time.Time // the newest version at or before this time (zero: the newest)
	To    string    // write under this folder instead of the original place (keeps the path below home)
	Home  string    // the home the original paths are under (for To)
	Force bool      // replace a different file in the way (it is backed up first)
}

// Restored is one file a restore wrote, or would not.
type Restored struct {
	Path    string // where it was written
	Version Version
	Status  string // restored, in-place (already identical), kept (a different file is in the way)
}

// ErrInTheWay means a different file is where a restore would write.
var ErrInTheWay = errors.New("a different file is in the way")

// VersionAt returns the version of path at a time (zero: the newest).
func (s *Store) VersionAt(path string, at time.Time) (*Version, error) {
	vs, err := s.versions(path, 0)
	if err != nil {
		return nil, err
	}
	for _, v := range vs {
		if at.IsZero() || v.At <= at.Unix() {
			return &v, nil
		}
	}
	if len(vs) == 0 {
		return nil, fmt.Errorf("no backup of %s", path)
	}
	return nil, fmt.Errorf("no backup of %s from before %s (the first is from %s)", filepath.Base(path), at.Format(time.DateTime),
		time.Unix(vs[len(vs)-1].At, 0).Format(time.DateTime))
}

// RestoreFile writes one file's version back and checks what was written.
func (s *Store) RestoreFile(src Source, opt RestoreOptions) (Restored, error) {
	v, err := s.VersionAt(src.Path, opt.At)
	if err != nil {
		return Restored{}, err
	}
	target := src.Path
	rel, underHome := homeRel(opt.Home, src.Path)
	switch {
	case opt.To != "":
		target = filepath.Join(opt.To, rel)
	case !underHome && opt.Home != "" && rel != filepath.Base(src.Path):
		// Backed up on another machine or account: the same place under this home.
		target = filepath.Join(opt.Home, rel)
	}
	r := Restored{Path: target, Version: *v}
	if same, exists := fileHas(target, v.SHA256); same {
		r.Status = "in-place"
		return r, nil
	} else if exists && !opt.Force {
		r.Status = "kept"
		return r, ErrInTheWay
	} else if exists && target == src.Path {
		// Keep what is being replaced: it may be newer than the backup.
		if _, err := s.backupOne(src); err != nil {
			return r, fmt.Errorf("could not back up the file being replaced: %w", err)
		}
	}
	data, err := s.Content(*v)
	if err != nil {
		return r, err
	}
	if err := writeChecked(target, data, v.SHA256); err != nil {
		return r, err
	}
	r.Status = "restored"
	if target == src.Path {
		// The restored file is the backed-up version: not a change to back up.
		if st, err := os.Stat(target); err == nil {
			_, _ = s.db.Exec(`UPDATE files SET missing_since=0, mtime=? WHERE path=?`, st.ModTime().UnixNano(), src.Path)
		}
	}
	return r, nil
}

// homeRel returns path below home. A path under another home (another
// machine or account) is taken from its agent folder (.claude, .codex,
// .gemini) on; failing that, just its name.
func homeRel(home, path string) (string, bool) {
	if home != "" {
		if rel, err := filepath.Rel(home, path); err == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
			return rel, true
		}
	}
	parts := strings.Split(strings.ReplaceAll(path, `\`, "/"), "/")
	for i, p := range parts {
		if p == ".claude" || p == ".codex" || p == ".gemini" {
			return filepath.Join(parts[i:]...), false
		}
	}
	return filepath.Base(path), false
}

// writeChecked writes data atomically, then reads it back and compares.
func writeChecked(target string, data []byte, sum string) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".owlid-restore-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	serr := tmp.Sync()
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	var rerr error
	for i := 0; i < 10; i++ { // Windows: a reader holding the file for a moment
		if rerr = os.Rename(tmp.Name(), target); rerr == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rerr != nil {
		_ = os.Remove(tmp.Name())
		return rerr
	}
	if same, _ := fileHas(target, sum); !same {
		return fmt.Errorf("%s was written but does not match the backup's checksum", target)
	}
	return nil
}

// fileHas reports whether path exists and whether its content has the checksum.
func fileHas(path, sum string) (same, exists bool) {
	f, err := os.Open(path)
	if err != nil {
		return false, false
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, true
	}
	return hex.EncodeToString(h.Sum(nil)) == sum, true
}
