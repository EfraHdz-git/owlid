package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/hub"
)

// A backup carries the database and the signing key; the drill opens it;
// restore brings both back and keeps the replaced database aside.
func TestHubBackupVerifyRestore(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	key := []byte("test-signing-seed")
	_ = os.WriteFile(filepath.Join(dir, hubKeyName), key, 0o600)

	store, err := hub.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AddUser(ctx, "ana", "", "admin", "", nil, time.Hour); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := hubBackup(ctx, store, dir, 7, &out, &errOut); code != ExitOK {
		t.Fatalf("backup: %s", errOut.String())
	}
	backup := latestBackup(dir)
	if backup == "" || !fileHas(strings.TrimSuffix(backup, ".db")+".key", key) {
		t.Fatalf("backup must hold the database and the signing key: %q", backup)
	}
	// The live hub moves on: a second user.
	if _, _, err := store.AddUser(ctx, "bo", "", "junior", "", nil, time.Hour); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()

	out.Reset()
	if code := hubBackupVerify(dir, "", &out, &errOut); code != ExitOK || !strings.Contains(out.String(), "integrity ok") ||
		!strings.Contains(out.String(), "users        1") {
		t.Fatalf("drill: %s %s", out.String(), errOut.String())
	}
	junk := filepath.Join(dir, "junk.db")
	_ = os.WriteFile(junk, []byte("not a database"), 0o600)
	if code := hubBackupVerify(dir, junk, &out, &errOut); code == ExitOK {
		t.Fatal("a file that is not a hub database must fail the drill")
	}
	if code := hubRestore(dir, junk, true, &out, &errOut); code == ExitOK {
		t.Fatal("restore must refuse an unverified file")
	}

	// Without --confirm nothing changes.
	if code := hubRestore(dir, backup, false, &out, &errOut); code != ExitOK || users(t, dir) != 2 {
		t.Fatal("restore without --confirm must not touch the database")
	}
	_ = os.Remove(filepath.Join(dir, hubKeyName)) // the disk lost the key too
	out.Reset()
	if code := hubRestore(dir, backup, true, &out, &errOut); code != ExitOK {
		t.Fatalf("restore: %s", errOut.String())
	}
	if users(t, dir) != 1 || !fileHas(filepath.Join(dir, hubKeyName), key) || !strings.Contains(out.String(), "signing key restored") {
		t.Fatalf("restored state: %s", out.String())
	}
	if aside, _ := filepath.Glob(filepath.Join(dir, "hub.db.before-restore-*")); len(aside) == 0 {
		t.Fatal("the replaced database must be kept aside")
	}
}

func fileHas(path string, want []byte) bool {
	got, err := os.ReadFile(path)
	return err == nil && bytes.Equal(got, want)
}

func users(t *testing.T, dir string) int {
	t.Helper()
	s, err := hub.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	us, _ := s.Users(context.Background())
	return len(us)
}
