package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/EfraHdz-git/owlid/internal/paths"
	"github.com/EfraHdz-git/owlid/internal/tokens"
)

const tokensUsage = `usage: owlid tokens [--days 7] [--by model|agent|project|day] [--json]

Tokens your AI coding agents used on this machine, read from their own
files (Claude Code transcripts, Codex sessions), and what they cost at list
API prices. On a subscription plan the cost is what the same use would
cost on the API, not your bill. Team-wide numbers are in the hub console.`

func runTokens(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tokens", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, tokensUsage) }
	days := fs.Int("days", 7, "days to include, today among them")
	by := fs.String("by", "model", "group by model, agent, project or day")
	asJSON := fs.Bool("json", false, "print JSON")
	if fs.Parse(args) != nil || *days < 1 || *days > 400 {
		return ExitUsage
	}
	key, ok := tokens.Keys(*by)
	if !ok {
		fmt.Fprintln(stderr, tokensUsage)
		return ExitUsage
	}
	dir, err := paths.Ensure()
	if err != nil {
		fmt.Fprintf(stderr, "owlid tokens: %v\n", err)
		return ExitError
	}
	store, err := tokens.Open(filepath.Join(dir, "tokens.db"))
	if err != nil {
		fmt.Fprintf(stderr, "owlid tokens: %v\n", err)
		return ExitError
	}
	defer func() { _ = store.Close() }()
	home, _ := os.UserHomeDir()
	ctx := context.Background()
	if _, err := store.Scan(ctx, tokens.Sources(home)); err != nil {
		fmt.Fprintf(stderr, "owlid tokens: %v\n", err)
		return ExitError
	}
	from := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -(*days - 1))
	rows, err := store.Daily(ctx, from, tokens.DefaultPrices())
	if err != nil {
		fmt.Fprintf(stderr, "owlid tokens: %v\n", err)
		return ExitError
	}
	sum := tokens.Summarize(rows, tokens.DefaultPrices(), key)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(sum)
		return ExitOK
	}
	printTokens(stdout, sum, *by, from)
	return ExitOK
}

func printTokens(w io.Writer, sum tokens.Summary, by string, from time.Time) {
	fmt.Fprintf(w, "Since %s, by %s (list API prices as of %s)\n\n", from.Format("2006-01-02"), by, sum.PricesAs)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, strings.ToUpper(by)+"\tCALLS\tINPUT\tCACHE READ\tCACHE WRITE\tOUTPUT\tTOTAL\tCOST\t")
	for _, g := range append(sum.Groups, sum.Total) {
		cost := fmt.Sprintf("$%.2f", g.Cost)
		if g.Unpriced == g.Tokens && g.Tokens > 0 {
			cost = "no price"
		} else if g.Unpriced > 0 {
			cost += "+"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t\n", g.Name, g.Calls, human(g.Input), human(g.CacheRead),
			human(g.CacheWrite5m+g.CacheWrite1h), human(g.Output), human(g.Tokens), cost)
	}
	_ = tw.Flush()
	if len(sum.Unpriced) > 0 {
		fmt.Fprintf(w, "\nNo list price for %s: counted in tokens, not in cost (\"+\" marks a cost without them).\n", strings.Join(sum.Unpriced, ", "))
	}
}

// human prints a token count briefly (1.2M, 35.4k).
func human(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.2fB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1e4:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	}
	return fmt.Sprint(n)
}
