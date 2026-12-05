package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/EfraHdz-git/owlid/internal/hub"
)

const hubUsage = `usage (run on the hub server; --data defaults to $OWLID_HUB_DIR or /var/lib/owlid-hub):
  owlid hub serve                                   run the hub (reads hub.yaml)
  owlid hub user add <name> --role <junior|senior|staff|admin> [--display "Full Name"] [--phone 5215512345678] [--groups security,ops]
  owlid hub user invite <name>                      print a new passkey invite link
  owlid hub user claude <name> --routine trig_... --token-file <file>   real-time Claude alerts (or --clear)
  owlid hub user list
  owlid hub device list
  owlid hub device revoke <device-id>
  owlid hub backup [--keep 7]                       snapshot the database and signing key into backups/ (keeps the newest N)
  owlid hub backup verify [file]                    restore drill: open a backup read-only (default: the newest) and show what it holds
  owlid hub restore <file> [--confirm]              replace the database with a verified backup (stop the hub first)`

// inviteTTL is how long a passkey invite link works.
const inviteTTL = 72 * time.Hour

func runHub(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hub", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	data := fs.String("data", hubDataDir(), "")
	role := fs.String("role", "", "")
	display := fs.String("display", "", "")
	phone := fs.String("phone", "", "")
	groups := fs.String("groups", "", "")
	keep := fs.Int("keep", 7, "")
	routine := fs.String("routine", "", "")
	tokenFile := fs.String("token-file", "", "")
	clearRoutine := fs.Bool("clear", false, "")
	confirm := fs.Bool("confirm", false, "")
	usage := func() int { fmt.Fprintln(stderr, hubUsage); return ExitUsage }
	if len(args) == 0 {
		return usage()
	}
	// Flags may follow positional words: split them out.
	var words, flags []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "--") {
			flags = append(flags, args[i])
			if !strings.Contains(args[i], "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		words = append(words, args[i])
	}
	if fs.Parse(flags) != nil {
		return usage()
	}
	cmd := strings.Join(words[:min(2, len(words))], " ")
	if words[0] == "serve" {
		return hubServe(*data, stderr)
	}
	// Verify and restore work on files, without opening the live database.
	if len(words) >= 2 && words[0] == "backup" && words[1] == "verify" {
		file := ""
		if len(words) > 2 {
			file = words[2]
		}
		return hubBackupVerify(*data, file, stdout, stderr)
	}
	if words[0] == "restore" {
		file := ""
		if len(words) > 1 {
			file = words[1]
		}
		return hubRestore(*data, file, *confirm, stdout, stderr)
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		fmt.Fprintf(stderr, "owlid hub: %v\n", err)
		return ExitError
	}
	cfg, err := hub.LoadConfig(*data)
	if err != nil {
		fmt.Fprintf(stderr, "owlid hub: %v\n", err)
		return ExitError
	}
	store, err := hub.OpenStore(*data)
	if err != nil {
		fmt.Fprintf(stderr, "owlid hub: %v\n", err)
		return ExitError
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	arg := func(i int) string {
		if len(words) > i {
			return words[i]
		}
		return ""
	}
	switch {
	case cmd == "user add" && arg(2) != "" && *role != "":
		var gs []string
		if *groups != "" {
			gs = strings.Split(*groups, ",")
		}
		u, tok, err := store.AddUser(ctx, arg(2), *display, *role, *phone, gs, inviteTTL)
		if err != nil {
			fmt.Fprintf(stderr, "owlid hub: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(stdout, "added %s (%s)\npasskey invite (valid %s, single use):\n%s/invite/%s\n", u.Name, u.Role, inviteTTL, cfg.URL, tok)
	case cmd == "user invite" && arg(2) != "":
		u, err := store.UserByName(ctx, arg(2))
		if err != nil {
			fmt.Fprintf(stderr, "owlid hub: no user %s\n", arg(2))
			return ExitError
		}
		tok, err := store.Invite(ctx, u.ID, inviteTTL)
		if err != nil {
			fmt.Fprintf(stderr, "owlid hub: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(stdout, "%s/invite/%s\n", cfg.URL, tok)
	case cmd == "user claude" && arg(2) != "":
		u, err := store.UserByName(ctx, arg(2))
		if err != nil {
			fmt.Fprintf(stderr, "owlid hub: no user %s\n", arg(2))
			return ExitError
		}
		if *clearRoutine {
			if err := store.SetClaudeRoutine(ctx, u.ID, "", ""); err != nil {
				fmt.Fprintf(stderr, "owlid hub: %v\n", err)
				return ExitError
			}
			fmt.Fprintf(stdout, "cleared the Claude routine of %s\n", u.Name)
			break
		}
		// The token is read from a file, never from the command line (shell
		// history, process lists).
		tok, err := os.ReadFile(*tokenFile)
		if err != nil || !strings.HasPrefix(*routine, "trig_") || !strings.HasPrefix(strings.TrimSpace(string(tok)), "sk-ant-") {
			fmt.Fprintln(stderr, "owlid hub: --routine must be a trig_ id and --token-file a file holding the sk-ant- token")
			return ExitUsage
		}
		if err := store.SetClaudeRoutine(ctx, u.ID, *routine, strings.TrimSpace(string(tok))); err != nil {
			fmt.Fprintf(stderr, "owlid hub: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(stdout, "%s: Claude routine %s set (token stored, not shown)\n", u.Name, *routine)
	case cmd == "user list":
		us, _ := store.Users(ctx)
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tROLE\tGROUPS\tPASSKEYS\tPHONE")
		for _, u := range us {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", u.Name, u.Role, strings.Join(u.Groups, ","), len(u.WebAuthnCredentials()), u.Phone)
		}
		_ = tw.Flush()
	case cmd == "device list":
		ds, _ := store.Devices(ctx, "")
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tOWNER\tLAST SEEN")
		for _, d := range ds {
			owner := d.UserID
			if u, err := store.User(ctx, d.UserID); err == nil {
				owner = u.Name
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", d.ID, d.Name, owner, d.LastSeen.Format(time.DateTime))
		}
		_ = tw.Flush()
	case words[0] == "backup":
		return hubBackup(ctx, store, *data, *keep, stdout, stderr)
	case cmd == "device revoke" && arg(2) != "":
		if err := store.RevokeDevice(ctx, arg(2)); err != nil {
			fmt.Fprintf(stderr, "owlid hub: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(stdout, "revoked %s\n", arg(2))
	default:
		return usage()
	}
	return ExitOK
}

func hubDataDir() string {
	if d := os.Getenv("OWLID_HUB_DIR"); d != "" {
		return d
	}
	return filepath.FromSlash("/var/lib/owlid-hub")
}

func hubServe(dir string, stderr io.Writer) int {
	log := slog.New(slog.NewTextHandler(stderr, nil))
	cfg, err := hub.LoadConfig(dir)
	if err != nil {
		log.Error("config", "err", err)
		return ExitError
	}
	store, err := hub.OpenStore(dir)
	if err != nil {
		log.Error("store", "err", err)
		return ExitError
	}
	defer func() { _ = store.Close() }()
	signer, err := hub.LoadOrCreateSigner(filepath.Join(dir, "hub.key"))
	if err != nil {
		log.Error("signing key", "err", err)
		return ExitError
	}
	srv, err := hub.New(cfg, store, signer, log)
	if err != nil {
		log.Error("hub", "err", err)
		return ExitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Serve(ctx); err != nil {
		log.Error("serve", "err", err)
		return ExitError
	}
	return ExitOK
}
