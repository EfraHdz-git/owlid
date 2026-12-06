package hubclient

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/posture"
	"github.com/EfraHdz-git/owlid/internal/stats"
	"github.com/EfraHdz-git/owlid/internal/tokens"
	"github.com/EfraHdz-git/owlid/internal/task"
)

// DeviceSettings are the company settings a device needs to know.
type DeviceSettings struct {
	// TaskContext: the company's lead agent receives the developer's latest
	// request with each escalation (redacted, short).
	TaskContext bool `json:"task_context"`
	// Reports: send daily counts per repository for the team's report.
	Reports bool `json:"reports"`
}

// settingsTTL is how long a fetched setting is used before asking again.
const settingsTTL = time.Minute

type settingsCache struct {
	mu      sync.Mutex
	at      time.Time
	current DeviceSettings
}

// Settings returns the company's device settings, cached for a minute. If
// the hub cannot be reached, the last known settings apply (off until the
// hub has said otherwise).
func (c *Client) Settings(ctx context.Context) DeviceSettings {
	c.settings.mu.Lock()
	defer c.settings.mu.Unlock()
	if time.Since(c.settings.at) < settingsTTL {
		return c.settings.current
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var s DeviceSettings
	if err := c.call(ctx, c.http, http.MethodGet, "/device/v1/settings", nil, &s); err == nil {
		c.settings.current = s
	}
	c.settings.at = time.Now()
	return c.settings.current
}

// SharesTask reports whether task context is on (for status output).
func (c *Client) SharesTask() bool { return c.Settings(context.Background()).TaskContext }

// TaskFor implements approval.TaskSharer: the developer's latest request in
// the session, only when the company turned on task context.
func (c *Client) TaskFor(tc *event.ToolCall) string {
	if tc.Transcript == "" || !c.Settings(context.Background()).TaskContext {
		return ""
	}
	return task.Latest(tc.Transcript)
}

// ReportsOn reports whether the company wants daily counts.
func (c *Client) ReportsOn(ctx context.Context) bool { return c.Settings(ctx).Reports }

// ReportUsage sends daily counts per repository (numbers only).
func (c *Client) ReportUsage(ctx context.Context, days []stats.RepoDay) error {
	return c.call(ctx, c.http, http.MethodPost, "/device/v1/usage", map[string]any{"days": days}, nil)
}

// ReportTokens sends daily token counts (numbers and names only), in
// batches the hub accepts.
func (c *Client) ReportTokens(ctx context.Context, rows []tokens.Row) error {
	for len(rows) > 0 {
		n := min(len(rows), 200)
		if err := c.call(ctx, c.http, http.MethodPost, "/device/v1/tokens", map[string]any{"days": rows[:n]}, nil); err != nil {
			return err
		}
		rows = rows[n:]
	}
	return nil
}

// ReportPosture sends this machine's supervision posture (no content).
func (c *Client) ReportPosture(ctx context.Context, r posture.Report) error {
	return c.call(ctx, c.http, http.MethodPost, "/device/v1/posture", r, nil)
}

// ReportSignals sends security findings and indicators (redacted) to the hub.
func (c *Client) ReportSignals(ctx context.Context, s hub.Signals) error {
	return c.call(ctx, c.http, http.MethodPost, "/device/v1/signals", s, nil)
}
