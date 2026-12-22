package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

const auditUsage = `usage:
  owlid audit verify                          check the hash chain and signatures of the local log
  owlid audit tail [-n 20]                    show the most recent decisions
  owlid audit export [-since DATE] [-o FILE]  write the log, signed, for an auditor (JSON lines)
  owlid audit verify-export FILE [-key HEX]   check an export offline (key from the hub's Devices page)
`

func runAudit(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, auditUsage)
		return ExitUsage
	}
	if args[0] == "verify-export" {
		return verifyExport(args[1:], stdout, stderr) // needs no local log
	}
	dir, err := paths.Dir()
	if err != nil {
		fmt.Fprintf(stderr, "owlid audit: %v\n", err)
		return ExitError
	}
	if _, err := os.Stat(paths.AuditDB(dir)); err != nil {
		// Read-only commands must not create state: report an empty log.
		if args[0] == "verify" {
			fmt.Fprintln(stdout, "ok: 0 entries (no audit log yet; the daemon creates it)")
			return ExitOK
		}
		if args[0] == "tail" {
			printRows(stdout, nil) // header only: consistent output for scripts
			return ExitOK
		}
	}
	store, err := audit.Open(paths.AuditDB(dir), nil)
	if err != nil {
		fmt.Fprintf(stderr, "owlid audit: %v\n", err)
		return ExitError
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()

	switch args[0] {
	case "verify":
		n, err := store.Verify(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "TAMPERED after %d valid entries: %v\n", n, err)
			return ExitError
		}
		fmt.Fprintf(stdout, "ok: %d entries, chain and signatures valid\n", n)
		return ExitOK
	case "tail":
		fs := flag.NewFlagSet("audit tail", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		n := fs.Int("n", 20, "")
		if err := fs.Parse(args[1:]); err != nil || *n < 1 {
			fmt.Fprint(stderr, auditUsage)
			return ExitUsage
		}
		rows, err := store.Rows(ctx, *n)
		if err != nil {
			fmt.Fprintf(stderr, "owlid audit: %v\n", err)
			return ExitError
		}
		printRows(stdout, rows)
		return ExitOK
	case "export":
		fs := flag.NewFlagSet("audit export", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		since := fs.String("since", "", "")
		out := fs.String("o", "", "")
		if err := fs.Parse(args[1:]); err != nil {
			fmt.Fprint(stderr, auditUsage)
			return ExitUsage
		}
		var from time.Time
		if *since != "" {
			if from, err = time.Parse("2006-01-02", *since); err != nil {
				fmt.Fprintln(stderr, "owlid audit export: -since must be a date like 2026-12-01")
				return ExitUsage
			}
		}
		w := stdout
		if *out != "" {
			f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				fmt.Fprintf(stderr, "owlid audit export: %v\n", err)
				return ExitError
			}
			defer func() { _ = f.Close() }()
			w = f
		}
		n, err := store.Export(ctx, w, from)
		if err != nil {
			fmt.Fprintf(stderr, "owlid audit export: %v\n", err)
			return ExitError
		}
		if *out != "" {
			fmt.Fprintf(stdout, "exported %d entries to %s (verify with: owlid audit verify-export %s)\n", n, *out, *out)
		}
		return ExitOK
	default:
		fmt.Fprint(stderr, auditUsage)
		return ExitUsage
	}
}

func printRows(w io.Writer, rows []audit.Row) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEQ\tTIME\tAGENT\tOUTCOME\tTOOL\tTARGET\tRULE\tDECIDED BY")
	for _, r := range rows {
		var e audit.Entry
		if err := json.Unmarshal([]byte(r.Body), &e); err != nil {
			fmt.Fprintf(tw, "%d\t?\t?\t?\t?\tunreadable entry\t\t\n", r.Seq)
			continue
		}
		target := e.ToolCall.Normalized.Target()
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Seq, e.Time.Local().Format("01-02 15:04:05"), actor(e.ToolCall),
			e.Decision.Outcome, e.ToolCall.Tool, truncate(target, 50), e.Decision.RuleID, decider(e.Decision))
	}
	_ = tw.Flush()
}

// actor is who acted: a registered autonomous agent (with its run), or the
// coding agent.
func actor(tc event.ToolCall) string {
	if p := tc.Principal; p != nil {
		if p.RunID != "" {
			return truncate(p.ID+" ("+p.RunID+")", 36)
		}
		return p.ID
	}
	return string(tc.Agent)
}

// decider is who decided: the rules, a one-time grant (and who approved
// it), the lead agent or a person.
func decider(d event.Decision) string {
	by := strings.TrimPrefix(string(d.DecidedBy), "human:")
	if d.DecidedBy == event.DecidedByGrant {
		// the reason reads "Owlid: approved earlier by <who> (one-time grant)"
		if _, who, ok := strings.Cut(d.Reason, " by "); ok {
			by = "grant: " + strings.TrimSuffix(who, " (one-time grant)")
		}
	}
	return truncate(by, 32)
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func verifyExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit verify-export", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	key := fs.String("key", "", "")
	if len(args) == 0 {
		fmt.Fprint(stderr, auditUsage)
		return ExitUsage
	}
	file := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		fmt.Fprint(stderr, auditUsage)
		return ExitUsage
	}
	data, err := os.ReadFile(file)
	if err != nil {
		fmt.Fprintf(stderr, "owlid audit verify-export: %v\n", err)
		return ExitError
	}
	if strings.Contains(strings.SplitN(string(data), "\n", 2)[0], hub.HubExportFormat) {
		hs, err := hub.VerifyHubExport(bytes.NewReader(data), *key)
		if err != nil {
			fmt.Fprintf(stderr, "INVALID: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(stdout, "ok: hub export from %s, %d requests and %d findings, signed by hub key %s\n", hs.Hub, hs.Requests, hs.Findings, hs.PublicKey)
		if *key == "" {
			fmt.Fprintln(stdout, "note: pass -key with the hub key your devices pinned (hub.json) to check who signed it")
		}
		return ExitOK
	}
	sum, err := audit.VerifyExport(bytes.NewReader(data), *key)
	if err != nil {
		fmt.Fprintf(stderr, "INVALID after %d valid entries: %v\n", sum.Entries, err)
		return ExitError
	}
	scope := "the whole log"
	if !sum.Complete {
		scope = fmt.Sprintf("entries %d to %d (compare the last hash with the head escrowed on the hub)", sum.FirstSeq, sum.LastSeq)
	}
	fmt.Fprintf(stdout, "ok: %d entries, chain and signatures valid; %s\ndevice key %s\nlast hash %s\n", sum.Entries, scope, sum.PublicKey, sum.LastHash)
	if *key == "" {
		fmt.Fprintln(stdout, "note: pass -key with the device key from the hub's Devices page to check who signed it")
	}
	return ExitOK
}
