package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/hub"
)

// The hub's signing key lives next to its database. Devices pin its public
// key at `owlid login`, so losing it breaks every device link: each backup
// carries a copy, and restore puts it back when it is missing.
const hubKeyName = "hub.key"

// hubBackup snapshots the database (and the signing key) into backups/ and
// prunes old snapshots, keeping the newest keep.
func hubBackup(ctx context.Context, store *hub.Store, dir string, keep int, stdout, stderr io.Writer) int {
	bdir := filepath.Join(dir, "backups")
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		fmt.Fprintf(stderr, "owlid hub backup: %v\n", err)
		return ExitError
	}
	stamp := "hub-" + time.Now().UTC().Format("20060102-150405")
	dst := filepath.Join(bdir, stamp+".db")
	if err := store.Backup(ctx, dst); err != nil {
		fmt.Fprintf(stderr, "owlid hub backup: %v\n", err)
		return ExitError
	}
	_ = os.Chmod(dst, 0o600)
	if key, err := os.ReadFile(filepath.Join(dir, hubKeyName)); err == nil {
		if err := os.WriteFile(filepath.Join(bdir, stamp+".key"), key, 0o600); err != nil {
			fmt.Fprintf(stderr, "owlid hub backup: signing key: %v\n", err)
			return ExitError
		}
	}
	prune(bdir, "hub-*.db", keep)
	prune(bdir, "hub-*.key", keep)
	fmt.Fprintf(stdout, "backed up to %s\n", dst)
	return ExitOK
}

// prune keeps the newest keep files matching pattern (timestamped names sort
// oldest first).
func prune(dir, pattern string, keep int) {
	old, _ := filepath.Glob(filepath.Join(dir, pattern))
	sort.Strings(old)
	for i := 0; i < len(old)-max(keep, 1); i++ {
		_ = os.Remove(old[i])
	}
}

// latestBackup is the newest database snapshot in dir/backups.
func latestBackup(dir string) string {
	all, _ := filepath.Glob(filepath.Join(dir, "backups", "hub-*.db"))
	if len(all) == 0 {
		return ""
	}
	sort.Strings(all)
	return all[len(all)-1]
}

func printReport(w io.Writer, path string, r hub.BackupReport) {
	fmt.Fprintf(w, "%s: integrity %s\n", path, r.Integrity)
	keys := make([]string, 0, len(r.Rows))
	for k := range r.Rows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "  %-12s %d\n", k, r.Rows[k])
	}
}

// hubBackupVerify is the restore drill: it opens a backup read-only and
// shows what it holds (the newest one when no file is given).
func hubBackupVerify(dir, file string, stdout, stderr io.Writer) int {
	if file == "" {
		file = latestBackup(dir)
	}
	if file == "" {
		fmt.Fprintln(stderr, "owlid hub backup verify: no backups in "+filepath.Join(dir, "backups"))
		return ExitError
	}
	r, err := hub.VerifyBackup(context.Background(), file)
	printReport(stdout, file, r)
	if err != nil {
		fmt.Fprintf(stderr, "owlid hub backup verify: %v\n", err)
		return ExitError
	}
	return ExitOK
}

// hubRestore replaces the live database with a verified backup. The hub must
// be stopped. The current database is kept aside, not deleted, and the
// signing key is restored only when it is missing: a different key on disk
// is reported, never overwritten.
func hubRestore(dir, file string, confirm bool, stdout, stderr io.Writer) int {
	if file == "" {
		fmt.Fprintln(stderr, "usage: owlid hub restore <backup.db> --confirm   (stop the hub first)")
		return ExitUsage
	}
	r, err := hub.VerifyBackup(context.Background(), file)
	printReport(stdout, file, r)
	if err != nil {
		fmt.Fprintf(stderr, "owlid hub restore: refusing: %v\n", err)
		return ExitError
	}
	if !confirm {
		fmt.Fprintln(stdout, "\nthe backup is sound. Stop the hub, then run again with --confirm to restore it.")
		return ExitOK
	}
	live := filepath.Join(dir, "hub.db")
	aside := live + ".before-restore-" + time.Now().UTC().Format("20060102-150405")
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(live + suffix); err == nil {
			if err := os.Rename(live+suffix, aside+suffix); err != nil {
				fmt.Fprintf(stderr, "owlid hub restore: %v (is the hub still running?)\n", err)
				return ExitError
			}
		}
	}
	data, err := os.ReadFile(file)
	if err == nil {
		err = os.WriteFile(live, data, 0o600)
	}
	if err != nil {
		fmt.Fprintf(stderr, "owlid hub restore: %v (the previous database is at %s)\n", err, aside)
		return ExitError
	}
	keyDst := filepath.Join(dir, hubKeyName)
	keySrc := strings.TrimSuffix(file, ".db") + ".key"
	backupKey, keyErr := os.ReadFile(keySrc)
	switch current, err := os.ReadFile(keyDst); {
	case err != nil && keyErr == nil:
		if err := os.WriteFile(keyDst, backupKey, 0o600); err != nil {
			fmt.Fprintf(stderr, "owlid hub restore: signing key: %v\n", err)
			return ExitError
		}
		fmt.Fprintln(stdout, "signing key restored from the backup")
	case err == nil && keyErr == nil && !bytes.Equal(current, backupKey):
		fmt.Fprintln(stderr, "warning: the signing key on disk differs from the backup's; devices linked with the backup's key will not trust this hub. The key was left unchanged.")
	case err != nil:
		fmt.Fprintln(stderr, "warning: no signing key on disk or in the backup; devices must log in again")
	}
	fmt.Fprintf(stdout, "restored %s (the previous database is at %s). Start the hub.\n", file, aside)
	return ExitOK
}
