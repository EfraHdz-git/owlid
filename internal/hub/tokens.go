package hub

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/tokens"
)

// Token usage (phase 9): devices send daily token counts per agent, model
// and repository, read from the agents' own files; the hub prices them at
// query time, so a corrected price applies to the past as well.

const tokensSchema = `CREATE TABLE IF NOT EXISTS token_days (device_id TEXT NOT NULL, day TEXT NOT NULL, agent TEXT NOT NULL, model TEXT NOT NULL,
  project TEXT NOT NULL, tier TEXT NOT NULL, sessions INTEGER NOT NULL, calls INTEGER NOT NULL, input INTEGER NOT NULL, cache_read INTEGER NOT NULL,
  cache_write_5m INTEGER NOT NULL, cache_write_1h INTEGER NOT NULL, output INTEGER NOT NULL, reasoning INTEGER NOT NULL,
  PRIMARY KEY (device_id, day, agent, model, project, tier));
CREATE INDEX IF NOT EXISTS token_days_day ON token_days(day);`

// TokenBy are the dimensions usage can be grouped by.
var TokenBy = []string{"person", "device", "agent", "model", "project", "day"}

func (s *Server) deviceTokens(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	var in struct {
		Days []tokens.Row `json:"days"`
	}
	if decodeMax(r, &in, 1<<20) != nil || len(in.Days) > 500 {
		fail(w, http.StatusBadRequest, "days are required (at most 500)")
		return
	}
	if !s.store.ReportSettings(r.Context()).Enabled {
		writeJSON(w, map[string]int{"stored": 0}) // the company turned reports off
		return
	}
	n := 0
	for _, x := range in.Days {
		if !validTokenRow(x) {
			continue
		}
		if _, err := s.store.db.ExecContext(r.Context(), `INSERT INTO token_days (device_id,day,agent,model,project,tier,sessions,calls,input,cache_read,
			cache_write_5m,cache_write_1h,output,reasoning) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(device_id,day,agent,model,project,tier) DO UPDATE SET sessions=excluded.sessions, calls=excluded.calls, input=excluded.input,
			cache_read=excluded.cache_read, cache_write_5m=excluded.cache_write_5m, cache_write_1h=excluded.cache_write_1h, output=excluded.output,
			reasoning=excluded.reasoning`, d.ID, x.Day, x.Agent, x.Model, x.Project, x.Tier, x.Sessions, x.Calls, x.Input, x.CacheRead,
			x.CacheWrite5m, x.CacheWrite1h, x.Output, x.Reasoning); err == nil {
			n++
		}
	}
	writeJSON(w, map[string]int{"stored": n})
}

func validTokenRow(x tokens.Row) bool {
	if _, err := time.Parse("2006-01-02", x.Day); err != nil {
		return false
	}
	for _, s := range []string{x.Agent, x.Model, x.Project} {
		if s == "" || len(s) > 200 {
			return false
		}
	}
	if x.Tier != "" && x.Tier != "long" {
		return false
	}
	for _, v := range []int64{x.Sessions, x.Calls, x.Input, x.CacheRead, x.CacheWrite5m, x.CacheWrite1h, x.Output, x.Reasoning} {
		if v < 0 || v > 1e13 {
			return false
		}
	}
	return true
}

// tokenRow is a stored row with whose device it came from.
type tokenRow struct {
	tokens.Row
	Person string
	Device string
}

// TokenRows returns the rows from the last days; with user set, only that
// person's devices.
func (s *Store) TokenRows(ctx context.Context, days int, user string) ([]tokenRow, error) {
	from := s.now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	q := `SELECT t.day,t.agent,t.model,t.project,t.tier,t.sessions,t.calls,t.input,t.cache_read,t.cache_write_5m,t.cache_write_1h,t.output,t.reasoning,
		COALESCE(u.name,'(removed)'),COALESCE(d.name,t.device_id) FROM token_days t LEFT JOIN devices d ON d.id=t.device_id LEFT JOIN users u ON u.id=d.user_id
		WHERE t.day >= ?`
	args := []any{from}
	if user != "" {
		q += ` AND u.name = ?`
		args = append(args, user)
	}
	rs, err := s.db.QueryContext(ctx, q+` ORDER BY t.day`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rs.Close() }()
	var out []tokenRow
	for rs.Next() {
		var x tokenRow
		if err := rs.Scan(&x.Day, &x.Agent, &x.Model, &x.Project, &x.Tier, &x.Sessions, &x.Calls, &x.Input, &x.CacheRead, &x.CacheWrite5m,
			&x.CacheWrite1h, &x.Output, &x.Reasoning, &x.Person, &x.Device); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rs.Err()
}

// seesTeamUsage: admins and staff see the whole team's usage, everyone
// else their own.
func seesTeamUsage(u *User) bool { return u.Role == "admin" || u.Role == "staff" }

// tokenSummary groups a person's view of usage.
func (s *Server) tokenSummary(ctx context.Context, u *User, days int, by string) (tokens.Summary, error) {
	scope := ""
	if !seesTeamUsage(u) {
		scope = u.Name
	}
	rows, err := s.store.TokenRows(ctx, days, scope)
	if err != nil {
		return tokens.Summary{}, err
	}
	plain := make([]tokens.Row, len(rows))
	names := make(map[int]string, len(rows))
	for i, x := range rows {
		plain[i] = x.Row
		switch by {
		case "person":
			names[i] = x.Person
		case "device":
			names[i] = x.Person + " on " + x.Device
		}
		plain[i].Key = strconv.Itoa(i)
	}
	key, ok := tokens.Keys(by)
	if !ok {
		key = func(r tokens.Row) string { i, _ := strconv.Atoi(r.Key); return names[i] }
	}
	return tokens.Summarize(plain, s.prices(), key), nil
}

func (s *Server) prices() tokens.Prices { return tokens.DefaultPrices().With(s.cfg.Prices) }

func (s *Server) consoleTokens(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	days = min(max(days, 1), 400)
	by := r.URL.Query().Get("by")
	if !validBy(by) {
		by = "person"
	}
	sum, err := s.tokenSummary(r.Context(), u, days, by)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"summary": sum, "days": days, "by": by, "team": seesTeamUsage(u),
		"reports_on": s.store.ReportSettings(r.Context()).Enabled})
}

func validBy(by string) bool {
	for _, b := range TokenBy {
		if b == by {
			return true
		}
	}
	return false
}

// mcpTokens answers "how many tokens / how much" for the assistant tool.
func (s *Server) mcpTokens(ctx context.Context, u *User, days int, by string) (string, error) {
	if days <= 0 {
		days = 7
	}
	days = min(days, 400)
	if !validBy(by) {
		by = "person"
	}
	sum, err := s.tokenSummary(ctx, u, days, by)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	scope := "the whole team"
	if !seesTeamUsage(u) {
		scope = "your own devices"
	}
	fmt.Fprintf(&b, "Token usage over the last %d days for %s, by %s (cost at list API prices as of %s; on subscription plans this is the API-equivalent, not the bill):\n",
		days, scope, by, sum.PricesAs)
	if len(sum.Groups) == 0 {
		b.WriteString("No usage reported yet. Devices report hourly while team reports are on.")
		return b.String(), nil
	}
	for _, g := range sum.Groups {
		fmt.Fprintf(&b, "- %s: %s tokens in %d calls (input %d, cache read %d, cache write %d, output %d), %s\n", g.Name, compact(g.Tokens),
			g.Calls, g.Input, g.CacheRead, g.CacheWrite5m+g.CacheWrite1h, g.Output, money(g))
	}
	fmt.Fprintf(&b, "Total: %s tokens in %d calls, %s.", compact(sum.Total.Tokens), sum.Total.Calls, money(sum.Total))
	if len(sum.Unpriced) > 0 {
		fmt.Fprintf(&b, " No price is set for %s, so those tokens are not in the cost (an admin can set one under prices in hub.yaml).", strings.Join(sum.Unpriced, ", "))
	}
	return b.String(), nil
}

func money(g tokens.Group) string {
	switch {
	case g.Tokens > 0 && g.Unpriced == g.Tokens:
		return "no price set"
	case g.Unpriced > 0:
		return fmt.Sprintf("$%.2f plus unpriced tokens", g.Cost)
	}
	return fmt.Sprintf("$%.2f", g.Cost)
}

func compact(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.2fB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	}
	return strconv.FormatInt(n, 10)
}
