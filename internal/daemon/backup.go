package daemon

import (
	"context"
	"os"
	"time"

	"github.com/EfraHdz-git/owlid/internal/backup"
)

const (
	backupEvery = 5 * time.Minute
	pruneEvery  = 24 * time.Hour
)

// WatchBackups copies what the agents changed (conversations, memory,
// rules) into the backup folder every few minutes, and drops old copies
// once a day. It runs until ctx ends.
func (d *Daemon) WatchBackups(ctx context.Context, s *backup.Store, keepDays int) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	var pruned time.Time
	for {
		if res, err := s.Run(ctx, backup.Sources(home)); err != nil && ctx.Err() == nil {
			d.log.Warn("backup pass failed", "err", err)
		} else if res.Versions > 0 || res.Errors > 0 {
			d.log.Debug("backup pass", "files", res.Files, "versions", res.Versions, "bytes", res.Bytes, "errors", res.Errors)
		}
		if time.Since(pruned) > pruneEvery {
			if res, err := s.Prune(keepDays, time.Now()); err != nil {
				d.log.Warn("backup prune failed", "err", err)
			} else if res.Versions > 0 {
				d.log.Info("old backups pruned", "versions", res.Versions, "freed", res.Freed)
			}
			pruned = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backupEvery):
		}
	}
}
