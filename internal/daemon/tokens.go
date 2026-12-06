package daemon

import (
	"context"
	"os"
	"time"

	"github.com/EfraHdz-git/owlid/internal/tokens"
)

// TokenReporter is the hub link's part that takes daily token counts.
type TokenReporter interface {
	ReportsOn(ctx context.Context) bool
	ReportTokens(ctx context.Context, rows []tokens.Row) error
}

const (
	tokensScanEvery   = 2 * time.Minute
	tokensReportEvery = time.Hour
	tokensKeep        = 400 * 24 * time.Hour // calls kept on this machine
)

// SetTokens gives the daemon its token store.
func (d *Daemon) SetTokens(s *tokens.Store) { d.tokens = s }

// WatchTokens keeps the token store current: what the agents wrote since
// the last read, every few minutes.
func (d *Daemon) WatchTokens(ctx context.Context) {
	if d.tokens == nil {
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	for {
		if res, err := d.tokens.Scan(ctx, tokens.Sources(home)); err != nil {
			d.log.Warn("token usage not read", "err", err)
		} else if res.Calls > 0 {
			d.log.Debug("token usage read", "files", res.Files, "calls", res.Calls)
		}
		_ = d.tokens.Prune(ctx, tokensKeep)
		select {
		case <-ctx.Done():
			return
		case <-time.After(tokensScanEvery):
		}
	}
}

// ReportTokens sends the last days' token counts to the hub every hour,
// while the company has reports on (numbers and names only: model, agent,
// repository, day; never prompts or code).
func (d *Daemon) ReportTokens(ctx context.Context, c TokenReporter) {
	if d.tokens == nil {
		return
	}
	for {
		if c.ReportsOn(ctx) {
			from := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -(usageDays - 1))
			if rows, err := d.tokens.Daily(ctx, from, tokens.DefaultPrices()); err == nil && len(rows) > 0 {
				send, cancel := context.WithTimeout(ctx, 30*time.Second)
				if err := c.ReportTokens(send, rows); err != nil {
					d.log.Error("token usage not reported", "err", err)
				}
				cancel()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(tokensReportEvery):
		}
	}
}
