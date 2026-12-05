package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/stats"
)

// Reports (phase 6): devices send daily counts per repository (numbers only,
// data class D) when the company has reports on; the hub sums them into the
// team's autonomy rate (agent actions that ran without interrupting anyone)
// and near misses per repository, shows them in the console and sends a
// weekly summary to admins. Per repository, never per person (P2).

const usageSchema = `CREATE TABLE IF NOT EXISTS usage (device_id TEXT NOT NULL, day TEXT NOT NULL, repo TEXT NOT NULL,
  total INTEGER NOT NULL, auto INTEGER NOT NULL, lead INTEGER NOT NULL, human INTEGER NOT NULL, denied INTEGER NOT NULL,
  near_miss INTEGER NOT NULL, PRIMARY KEY (device_id, day, repo));`

// ReportSettings is the company's choice (settings key "reports").
type ReportSettings struct {
	Enabled bool `json:"enabled"`
}

// ReportSettings returns the company's report settings (on by default).
func (s *Store) ReportSettings(ctx context.Context) ReportSettings {
	r := ReportSettings{Enabled: true}
	var v string
	if s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='reports'`).Scan(&v) == nil {
		_ = json.Unmarshal([]byte(v), &r)
	}
	return r
}

func (s *Store) setting(ctx context.Context, key string) string {
	var v string
	_ = s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v
}

func (s *Store) setSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// deviceUsage is POST /device/v1/usage: a device's daily counts (replaced
// for each device, day and repository it sends).
func (s *Server) deviceUsage(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	var in struct {
		Days []stats.RepoDay `json:"days"`
	}
	if decode(r, &in) != nil || len(in.Days) > 1000 {
		fail(w, http.StatusBadRequest, "days are required (at most 1000)")
		return
	}
	if !s.store.ReportSettings(r.Context()).Enabled {
		writeJSON(w, map[string]int{"stored": 0}) // the company turned reports off
		return
	}
	n := 0
	for _, x := range in.Days {
		if _, err := time.Parse("2006-01-02", x.Day); err != nil || x.Repo == "" || len(x.Repo) > 200 || x.Total < 0 {
			continue
		}
		if _, err := s.store.db.ExecContext(r.Context(), `INSERT INTO usage (device_id,day,repo,total,auto,lead,human,denied,near_miss) VALUES (?,?,?,?,?,?,?,?,?)
			ON CONFLICT(device_id,day,repo) DO UPDATE SET total=excluded.total, auto=excluded.auto, lead=excluded.lead, human=excluded.human,
			denied=excluded.denied, near_miss=excluded.near_miss`, d.ID, x.Day, x.Repo, x.Total, x.Auto, x.Lead, x.Human, x.Denied, x.NearMiss); err == nil {
			n++
		}
	}
	writeJSON(w, map[string]int{"stored": n})
}

// Report is the team's summary over a period.
type Report struct {
	From     string       `json:"from"`
	To       string       `json:"to"`
	Totals   ReportLine   `json:"totals"`
	Repos    []ReportLine `json:"repos"`
	Days     []ReportLine `json:"days"`
	Findings int          `json:"findings"` // security findings raised in the period
}

// ReportLine is one repository's or day's counts.
type ReportLine struct {
	Name     string  `json:"name"`
	Total    int     `json:"total"`
	Auto     int     `json:"auto"`
	Lead     int     `json:"lead"`
	Human    int     `json:"human"`
	Denied   int     `json:"denied"`
	NearMiss int     `json:"near_miss"`
	Autonomy float64 `json:"autonomy"` // share that ran without a person: (auto + lead) / (total - denied)
}

func (l *ReportLine) add(x ReportLine) {
	l.Total += x.Total
	l.Auto += x.Auto
	l.Lead += x.Lead
	l.Human += x.Human
	l.Denied += x.Denied
	l.NearMiss += x.NearMiss
}

func (l *ReportLine) finish() {
	if ran := l.Total - l.Denied; ran > 0 {
		l.Autonomy = float64(l.Auto+l.Lead) / float64(ran)
	}
}

// BuildReport sums the last days (today included).
func (s *Store) BuildReport(ctx context.Context, days int) (Report, error) {
	to := s.now().UTC()
	from := to.AddDate(0, 0, -(days - 1))
	rep := Report{From: from.Format("2006-01-02"), To: to.Format("2006-01-02")}
	rows, err := s.db.QueryContext(ctx, `SELECT day, repo, total, auto, lead, human, denied, near_miss FROM usage WHERE day >= ? AND day <= ?`, rep.From, rep.To)
	if err != nil {
		return rep, err
	}
	defer func() { _ = rows.Close() }()
	repos, byDay := map[string]*ReportLine{}, map[string]*ReportLine{}
	for rows.Next() {
		var day string
		var x ReportLine
		if err := rows.Scan(&day, &x.Name, &x.Total, &x.Auto, &x.Lead, &x.Human, &x.Denied, &x.NearMiss); err != nil {
			return rep, err
		}
		if repos[x.Name] == nil {
			repos[x.Name] = &ReportLine{Name: x.Name}
		}
		if byDay[day] == nil {
			byDay[day] = &ReportLine{Name: day}
		}
		repos[x.Name].add(x)
		byDay[day].add(x)
		rep.Totals.add(x)
	}
	rep.Totals.finish()
	for _, l := range repos {
		l.finish()
		rep.Repos = append(rep.Repos, *l)
	}
	sort.Slice(rep.Repos, func(i, j int) bool {
		if rep.Repos[i].NearMiss != rep.Repos[j].NearMiss {
			return rep.Repos[i].NearMiss > rep.Repos[j].NearMiss
		}
		return rep.Repos[i].Total > rep.Repos[j].Total
	})
	for _, l := range byDay {
		l.finish()
		rep.Days = append(rep.Days, *l)
	}
	sort.Slice(rep.Days, func(i, j int) bool { return rep.Days[i].Name < rep.Days[j].Name })
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE created >= ?`, from.Truncate(24*time.Hour).Unix()).Scan(&rep.Findings)
	if rep.Repos == nil {
		rep.Repos, rep.Days = []ReportLine{}, []ReportLine{}
	}
	return rep, nil
}

func (s *Server) consoleReport(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	rep, err := s.store.BuildReport(r.Context(), min(max(days, 1), 90))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"report": rep, "settings": s.store.ReportSettings(r.Context())}
	writeJSON(w, out)
}

func (s *Server) consoleSetReports(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var in ReportSettings
	if decode(r, &in) != nil {
		fail(w, http.StatusBadRequest, "enabled is required")
		return
	}
	v, _ := json.Marshal(in)
	if err := s.store.setSetting(r.Context(), "reports", string(v)); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("report settings", "enabled", in.Enabled, "by", admin.Name)
	writeJSON(w, in)
}

// WeeklyReport sends last week's summary to admins on Monday (from 15:00
// UTC, morning in the Americas), once per week.
func (s *Server) WeeklyReport(ctx context.Context) {
	now := s.store.now().UTC()
	if !s.store.ReportSettings(ctx).Enabled || now.Weekday() != time.Monday || now.Hour() < 15 {
		return
	}
	year, week := now.ISOWeek()
	key := fmt.Sprintf("%d-W%02d", year, week)
	if s.store.setting(ctx, "report_sent") == key {
		return
	}
	_ = s.store.setSetting(ctx, "report_sent", key)
	rep, err := s.store.BuildReport(ctx, 7)
	if err != nil || rep.Totals.Total == 0 {
		return
	}
	text := reportText(rep) + " Details: " + s.cfg.URL + "/console/reports"
	users, _ := s.store.Users(ctx)
	ns := s.store.Notifications(ctx)
	for _, u := range users {
		if u.Role == "admin" {
			s.tellPerson(ctx, ns, u, "Owlid weekly report", text, "report")
		}
	}
	s.companyEvent(ctx, ns, "owlid.report", "rpt_"+key, now, map[string]any{"week": key, "report": rep})
	s.chatWeekly(ctx, reportText(rep))
	s.log.Info("weekly report sent", "week", key, "actions", rep.Totals.Total)
}

func reportText(rep Report) string {
	t := rep.Totals
	text := fmt.Sprintf("Last 7 days: %d agent actions; %.0f%% ran without interrupting anyone (lead agent settled %d); %d blocked; %d near misses; %d security findings.",
		t.Total, t.Autonomy*100, t.Lead, t.Denied, t.NearMiss, rep.Findings)
	var hot []string
	for _, r := range rep.Repos {
		if r.NearMiss > 0 && len(hot) < 3 {
			hot = append(hot, fmt.Sprintf("%s (%d)", r.Name, r.NearMiss))
		}
	}
	if len(hot) > 0 {
		text += " Near misses in " + strings.Join(hot, ", ") + "."
	}
	return text
}
