package hub

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
)

// BackupReport is what a backup holds, checked by opening it read-only.
type BackupReport struct {
	Integrity string         // "ok" when SQLite's integrity check passes
	Rows      map[string]int // rows per key table; -1 when the table is missing
}

// backupTables are counted to show a backup holds the hub's data.
var backupTables = []string{"users", "devices", "requests", "findings", "catalog", "audit_heads"}

// VerifyBackup opens a backup read-only, runs SQLite's integrity check and
// counts the rows of the key tables. A restore drill runs it on the newest
// backup; restore runs it before touching the live database.
func VerifyBackup(ctx context.Context, path string) (BackupReport, error) {
	r := BackupReport{Rows: map[string]int{}}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		return r, err
	}
	defer func() { _ = db.Close() }()
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&r.Integrity); err != nil {
		return r, fmt.Errorf("not a readable hub database: %w", err)
	}
	for _, t := range backupTables {
		n := -1
		_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+t).Scan(&n) // fixed names, not input
		r.Rows[t] = n
	}
	if r.Integrity != "ok" {
		return r, fmt.Errorf("integrity check failed: %s", r.Integrity)
	}
	if r.Rows["users"] < 0 {
		return r, fmt.Errorf("no users table: not a hub database")
	}
	return r, nil
}
