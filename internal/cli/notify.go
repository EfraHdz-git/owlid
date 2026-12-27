package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

const notifyUsage = `usage:
  owlid notify setup [ntfy] [--server https://ntfy.sh] [--token T]
  owlid notify setup whatsapp --phone-number-id ID --token-file F --to NUMBER [--to NUMBER]
                              --template NAME [--language en_US] [--param "{title}" --param "{summary}"]
  owlid notify test           send a test through every configured channel
  owlid notify remove <ntfy|whatsapp>

Restart the daemon after changing channels.
`

func runNotify(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, notifyUsage)
		return ExitUsage
	}
	dir, err := paths.Ensure()
	if err != nil {
		fmt.Fprintf(stderr, "owlid notify: %v\n", err)
		return ExitError
	}
	cfg, err := config.Load(dir)
	if err != nil {
		fmt.Fprintf(stderr, "owlid notify: %v\n", err)
		return ExitError
	}
	save := func() int {
		if err := config.Save(dir, cfg); err != nil {
			fmt.Fprintf(stderr, "owlid notify: %v\n", err)
			return ExitError
		}
		return ExitOK
	}

	switch {
	case args[0] == "setup" && (len(args) == 1 || args[1] == "ntfy" || strings.HasPrefix(args[1], "-")):
		rest := args[1:]
		if len(rest) > 0 && rest[0] == "ntfy" {
			rest = rest[1:]
		}
		fs := flag.NewFlagSet("notify setup ntfy", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		server := fs.String("server", "https://ntfy.sh", "")
		token := fs.String("token", "", "")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			fmt.Fprint(stderr, notifyUsage)
			return ExitUsage
		}
		cfg.Ntfy = config.NewNtfy(*server, *token)
		if code := save(); code != ExitOK {
			return code
		}
		fmt.Fprintf(stdout, `ntfy configured.

1. Install the ntfy app (Android, iOS) or open %[1]s in a browser.
2. Subscribe to this topic (keep it private; anyone with the name can read it):
     %[2]s   on server %[1]s
3. Restart the daemon, then run: owlid notify test
4. When you step away: owlid away    (back at the desk: owlid desk)
`, cfg.Ntfy.Server, cfg.Ntfy.Topic)
		return ExitOK

	case args[0] == "setup" && args[1] == "whatsapp":
		w, ok := parseWhatsAppSetup(args[2:], stderr)
		if !ok {
			return ExitUsage
		}
		cfg.WhatsApp = w
		if code := save(); code != ExitOK {
			return code
		}
		fmt.Fprintf(stdout, "whatsapp configured: template %q to %d recipient(s). Restart the daemon, then run: owlid notify test\n", w.Template, len(w.To))
		return ExitOK

	case args[0] == "remove" && len(args) == 2 && (args[1] == "ntfy" || args[1] == "whatsapp"):
		if args[1] == "ntfy" {
			cfg.Ntfy = nil
		} else {
			cfg.WhatsApp = nil
		}
		return save()

	case args[0] == "test" && len(args) == 1:
		channels := buildChannels(cfg, hostname(), dir, false) // test every configured channel
		if len(channels) == 0 {
			fmt.Fprintln(stderr, "owlid notify: no channel configured; run `owlid notify setup`")
			return ExitError
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, ch := range channels {
			if err := ch.Channel.Test(ctx); err != nil {
				fmt.Fprintf(stderr, "%-9s FAILED: %v\n", ch.Name, err)
				continue
			}
			fmt.Fprintf(stdout, "%-9s sent\n", ch.Name)
		}
		return ExitOK

	default:
		fmt.Fprint(stderr, notifyUsage)
		return ExitUsage
	}
}

func parseWhatsAppSetup(args []string, stderr io.Writer) (*config.WhatsApp, bool) {
	fs := flag.NewFlagSet("notify setup whatsapp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var to, params stringList
	phone := fs.String("phone-number-id", "", "")
	tokenFile := fs.String("token-file", "", "")
	template := fs.String("template", "", "")
	language := fs.String("language", "en_US", "")
	fs.Var(&to, "to", "")
	fs.Var(&params, "param", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *phone == "" || *tokenFile == "" || *template == "" || len(to) == 0 {
		fmt.Fprint(stderr, notifyUsage)
		return nil, false
	}
	// The token is read from a file so it never appears in shell history,
	// process listings or the audit log.
	token, err := os.ReadFile(*tokenFile)
	if err != nil || strings.TrimSpace(string(token)) == "" {
		fmt.Fprintf(stderr, "owlid notify: cannot read a token from %s\n", *tokenFile)
		return nil, false
	}
	for i, n := range to {
		to[i] = strings.TrimLeft(strings.NewReplacer(" ", "", "-", "", "(", "", ")", "").Replace(n), "+")
	}
	return &config.WhatsApp{PhoneNumberID: *phone, Token: strings.TrimSpace(string(token)), To: to,
		Template: *template, Language: *language, Params: params}, true
}
