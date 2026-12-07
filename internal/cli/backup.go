package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/EfraHdz-git/owlid/internal/backup"
	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

const backupUsage = `usage: owlid backup [status]
       owlid backup now
       owlid backup list [--kind conversation|memory|rules] [--all]
       owlid backup show <conversation id | file>
       owlid backup restore <conversation id | file> [--at TIME] [--to DIR] [--force]
       owlid backup verify
       owlid backup prune [--keep-days N]

Copies of what your AI agents remember: conversations (Claude Code, Codex),
memory files, and user-level rules, skills and commands. The daemon takes
them every 5 minutes; settings and credentials are never copied.

restore puts a conversation (or file) back where it was and checks it
against the checksum taken at backup time. It does not replace a different
file unless --force (that file is backed up first). --at picks the copy
from that time ("2026-12-01", "2026-12-01 15:30"); --to writes under
another folder instead.`

func runBackup(args []string, stdout, stderr io.Writer) int {
	cmd := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	dir, err := paths.Ensure()
	if err != nil {
		fmt.Fprintf(stderr, "owlid backup: %v\n", err)
		return ExitError
	}
	cfg, err := config.Load(dir)
	if err != nil {
		fmt.Fprintf(stderr, "owlid backup: %v\n", err)
		return ExitError
	}
	s, err := backup.Open(cfg.BackupDir(dir))
	if err != nil {
		fmt.Fprintf(stderr, "owlid backup: %v\n", err)
		return ExitError
	}
	defer func() { _ = s.Close() }()
	home, _ := os.UserHomeDir()
	b := backupCmd{s: s, cfg: cfg, home: home, out: stdout, errw: stderr}
	switch cmd {
	case "status":
		return b.status()
	case "now":
		return b.now()
	case "list":
		return b.list(args)
	case "show":
		return b.show(args)
	case "restore":
		return b.restore(args)
	case "verify":
		return b.verify()
	case "prune":
		return b.prune(args)
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, backupUsage)
		return ExitOK
	}
	fmt.Fprintln(stderr, backupUsage)
	return ExitUsage
}

type backupCmd struct {
	s    *backup.Store
	cfg  *config.Config
	home string
	out  io.Writer
	errw io.Writer
}

func (b backupCmd) fail(err error) int {
	fmt.Fprintf(b.errw, "owlid backup: %v\n", err)
	return ExitError
}

func (b backupCmd) pass() (backup.RunResult, error) {
	return b.s.Run(context.Background(), backup.Sources(b.home))
}

func (b backupCmd) status() int {
	st, err := b.s.Status()
	if err != nil {
		return b.fail(err)
	}
	on := "on (every 5 minutes, while the daemon runs)"
	if !b.cfg.BackupOn() {
		on = "off (backup.enabled: false in config.yaml)"
	}
	fmt.Fprintf(b.out, "Backups:        %s\n", on)
	fmt.Fprintf(b.out, "Folder:         %s\n", b.s.Dir())
	fmt.Fprintf(b.out, "Files:          %d (%d conversations, %d no longer on disk)\n", st.Files, st.Conversations, st.Missing)
	fmt.Fprintf(b.out, "Copies:         %d, %s on disk; older copies kept %d days\n", st.Versions, bytesHuman(st.Stored), b.cfg.BackupKeepDays())
	if st.LastRun > 0 {
		fmt.Fprintf(b.out, "Last pass:      %s (%d errors)\n", ago(st.LastRun), st.LastErrors)
	} else {
		fmt.Fprintln(b.out, "Last pass:      never (run owlid backup now)")
	}
	return ExitOK
}

func (b backupCmd) now() int {
	res, err := b.pass()
	if err != nil {
		return b.fail(err)
	}
	fmt.Fprintf(b.out, "Looked at %d files: %d new copies (%s)", res.Files, res.Versions, bytesHuman(res.Bytes))
	if res.Missing > 0 {
		fmt.Fprintf(b.out, ", %d backed-up files no longer on disk", res.Missing)
	}
	fmt.Fprintln(b.out)
	if res.Errors > 0 {
		fmt.Fprintf(b.out, "%d files could not be backed up; they are tried again next pass:\n", res.Errors)
		for _, f := range res.Failed {
			fmt.Fprintf(b.out, "  %s\n", tildePath(f, b.home))
		}
	}
	return ExitOK
}

func (b backupCmd) list(args []string) int {
	fs := flag.NewFlagSet("backup list", flag.ContinueOnError)
	fs.SetOutput(b.errw)
	kind := fs.String("kind", backup.KindConversation, "conversation, memory or rules")
	all := fs.Bool("all", false, "list everything, not the latest 30")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	if _, err := b.pass(); err != nil { // so a file deleted a minute ago shows as deleted
		return b.fail(err)
	}
	es, err := b.s.List(*kind)
	if err != nil {
		return b.fail(err)
	}
	if len(es) == 0 {
		fmt.Fprintf(b.out, "No %s backups yet.\n", *kind)
		return ExitOK
	}
	shown := es
	if !*all && len(shown) > 30 {
		shown = shown[:30]
	}
	tw := tabwriter.NewWriter(b.out, 0, 0, 2, ' ', 0)
	if *kind == backup.KindConversation {
		ids := make([]string, len(es))
		for i, e := range es {
			ids[i] = e.Session
		}
		short := shortIDs(ids)
		fmt.Fprintln(tw, "ID\tAGENT\tCHANGED\tSTATE\tSIZE\tPROJECT\tTITLE")
		for _, e := range shown {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", short[e.Session], e.Agent, ago(e.LastChange), state(e),
				bytesHuman(e.Size), filepath.Base(e.Project), clipText(e.Title, 60))
		}
	} else {
		fmt.Fprintln(tw, "FILE\tAGENT\tCHANGED\tSTATE\tCOPIES\tSIZE")
		for _, e := range shown {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", tildePath(e.Path, b.home), e.Agent, ago(e.LastChange), state(e), e.Versions, bytesHuman(e.Size))
		}
	}
	_ = tw.Flush()
	if len(shown) < len(es) {
		fmt.Fprintf(b.out, "\n%d more (--all to list them).\n", len(es)-len(shown))
	}
	return ExitOK
}

// target finds the files an argument names: a file path, or a conversation id.
func (b backupCmd) target(arg string) ([]backup.Entry, error) {
	if strings.ContainsAny(arg, `/\`) || strings.HasPrefix(arg, "~") {
		p := arg
		if strings.HasPrefix(p, "~") {
			p = filepath.Join(b.home, p[1:])
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		e, err := b.s.File(abs)
		if err != nil {
			return nil, err
		}
		return []backup.Entry{*e}, nil
	}
	return b.s.Session(arg)
}

func (b backupCmd) show(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(b.errw, backupUsage)
		return ExitUsage
	}
	es, err := b.target(args[0])
	if err != nil {
		return b.fail(err)
	}
	if e := es[0]; e.Session != "" {
		fmt.Fprintf(b.out, "%s conversation %s\n", e.Agent, e.Session)
		if e.Title != "" {
			fmt.Fprintf(b.out, "Title:    %s\n", e.Title)
		}
		if e.Project != "" {
			fmt.Fprintf(b.out, "Project:  %s\n", e.Project)
		}
		fmt.Fprintln(b.out)
	}
	for _, e := range es {
		fmt.Fprintf(b.out, "%s (%s)\n", tildePath(e.Path, b.home), state(e))
		vs, err := b.s.Versions(e.Path)
		if err != nil {
			return b.fail(err)
		}
		for i, v := range vs {
			if i == 5 && len(vs) > 6 {
				fmt.Fprintf(b.out, "  ... %d older copies\n", len(vs)-5)
				break
			}
			fmt.Fprintf(b.out, "  %s  %s\n", time.Unix(v.At, 0).Format("2006-01-02 15:04"), bytesHuman(v.Size))
		}
	}
	return ExitOK
}

func (b backupCmd) restore(args []string) int {
	fs := flag.NewFlagSet("backup restore", flag.ContinueOnError)
	fs.SetOutput(b.errw)
	at := fs.String("at", "", "the copy from this time")
	to := fs.String("to", "", "write under this folder instead")
	force := fs.Bool("force", false, "replace a different file (it is backed up first)")
	var target string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	if fs.Parse(args) != nil || target == "" && fs.NArg() != 1 {
		fmt.Fprintln(b.errw, backupUsage)
		return ExitUsage
	}
	if target == "" {
		target = fs.Arg(0)
	}
	opt := backup.RestoreOptions{To: *to, Home: b.home, Force: *force}
	if *at != "" {
		t, err := parseWhen(*at)
		if err != nil {
			return b.fail(err)
		}
		opt.At = t
	}
	if opt.To != "" {
		abs, err := filepath.Abs(opt.To)
		if err != nil {
			return b.fail(err)
		}
		opt.To = abs
	}
	es, err := b.target(target)
	if err != nil {
		return b.fail(err)
	}
	kept := 0
	for _, e := range es {
		r, err := b.s.RestoreFile(e.Source(), opt)
		switch {
		case errors.Is(err, backup.ErrInTheWay):
			kept++
			fmt.Fprintf(b.out, "kept      %s (a different file is there; --force replaces it)\n", tildePath(r.Path, b.home))
		case err != nil:
			return b.fail(fmt.Errorf("%s: %w", tildePath(e.Path, b.home), err))
		case r.Status == "in-place":
			fmt.Fprintf(b.out, "in place  %s (already identical)\n", tildePath(r.Path, b.home))
		default:
			fmt.Fprintf(b.out, "restored  %s (copy of %s, %s, checksum verified)\n", tildePath(r.Path, b.home),
				time.Unix(r.Version.At, 0).Format("2006-01-02 15:04"), bytesHuman(r.Version.Size))
		}
	}
	if kept > 0 {
		return ExitError
	}
	if e := es[0]; e.Kind == backup.KindConversation && opt.To == "" {
		fmt.Fprintf(b.out, "\nResume it with:\n  %s\n", resumeCommand(e))
	}
	return ExitOK
}

func resumeCommand(e backup.Entry) string {
	cmd := "claude --resume " + e.Session
	switch e.Agent {
	case "codex":
		cmd = "codex resume " + e.Session
	case "copilot": // Copilot CLI; VS Code lists restored sessions in its chat history
		cmd = "copilot --resume " + e.Session
	}
	if e.Project != "" {
		return "cd \"" + e.Project + "\"\n  " + cmd
	}
	return cmd
}

func (b backupCmd) verify() int {
	n, problems, err := b.s.Verify()
	if err != nil {
		return b.fail(err)
	}
	for _, p := range problems {
		fmt.Fprintf(b.out, "damaged  %s (copy %d): %s\n", tildePath(p.Path, b.home), p.Version, p.Err)
	}
	if len(problems) > 0 {
		fmt.Fprintf(b.out, "%d of %d copies cannot be restored.\n", len(problems), n)
		return ExitError
	}
	fmt.Fprintf(b.out, "All %d copies read back and match their checksums.\n", n)
	return ExitOK
}

func (b backupCmd) prune(args []string) int {
	fs := flag.NewFlagSet("backup prune", flag.ContinueOnError)
	fs.SetOutput(b.errw)
	keep := fs.Int("keep-days", b.cfg.BackupKeepDays(), "days of older copies to keep")
	if fs.Parse(args) != nil || *keep < 1 {
		return ExitUsage
	}
	res, err := b.s.Prune(*keep, time.Now())
	if err != nil {
		return b.fail(err)
	}
	fmt.Fprintf(b.out, "Dropped %d older copies, freed %s. The newest copy of every file is kept.\n", res.Versions, bytesHuman(res.Freed))
	return ExitOK
}

func parseWhen(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, nil
		}
	}
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		return t.AddDate(0, 0, 1).Add(-time.Second), nil // the end of that day
	}
	return time.Time{}, fmt.Errorf("--at %q: use 2026-12-01 or 2026-12-01 15:30", s)
}

func state(e backup.Entry) string {
	if e.MissingSince > 0 {
		return "deleted " + ago(e.MissingSince)
	}
	return "present"
}

// shortIDs gives each id its shortest prefix (8 characters at least) that
// no other id shares: Codex ids start with the time, so 8 can collide.
func shortIDs(ids []string) map[string]string {
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	out := make(map[string]string, len(ids))
	for i, id := range sorted {
		n := min(8, len(id))
		for _, other := range []int{i - 1, i + 1} {
			if other < 0 || other >= len(sorted) || sorted[other] == id {
				continue
			}
			o := sorted[other]
			k := 0
			for k < len(id) && k < len(o) && id[k] == o[k] {
				k++
			}
			n = max(n, min(k+1, len(id)))
		}
		out[id] = id[:n]
	}
	return out
}

func clipText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-3]) + "..."
	}
	return s
}

func tildePath(p, home string) string {
	if home != "" {
		if rel, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.Join("~", rel)
		}
	}
	return p
}

func ago(unix int64) string {
	d := time.Since(time.Unix(unix, 0))
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return time.Unix(unix, 0).Format("2006-01-02")
}

func bytesHuman(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
