package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/bundles"
	"github.com/EfraHdz-git/owlid/internal/daemon"
	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/hubclient"
	"github.com/EfraHdz-git/owlid/internal/notify"
	"github.com/EfraHdz-git/owlid/internal/paths"
	"github.com/EfraHdz-git/owlid/internal/trust"
)

// runLogin enrolls this machine with a hub: owlid login https://hub.example.com
func runLogin(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: owlid login <hub-url>   (for example https://owlid.codetrend.com)")
		return ExitUsage
	}
	dir, err := paths.Ensure()
	if err != nil {
		fmt.Fprintf(stderr, "owlid login: %v\n", err)
		return ExitError
	}
	if l, _ := hubclient.Load(dir); l != nil {
		fmt.Fprintf(stdout, "this machine is linked to %s as %s; run `owlid logout` first to switch\n", l.URL, l.User)
		return ExitOK
	}
	host, _ := os.Hostname()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	link, err := hubclient.Login(ctx, args[0], host, stdout, openBrowser)
	if err != nil {
		fmt.Fprintf(stderr, "owlid login: %v\n", err)
		return ExitError
	}
	if err := link.Save(dir); err != nil {
		fmt.Fprintf(stderr, "owlid login: %v\n", err)
		return ExitError
	}
	// Pin the team roster now, at the moment of trust (as with the hub key).
	// A new hub link starts a new chain of trust.
	_ = os.Remove(filepath.Join(dir, "roster.json"))
	if c, err := hubclient.New(link); err == nil {
		if t, err := trust.Open(dir, link.URL); err == nil {
			_ = t.OpenFirstUse() // this is the moment of trust: the first roster may be pinned
			c.UseTrust(t)
			switch v, err := c.RefreshRoster(ctx); {
			case err != nil:
				fmt.Fprintf(stdout, "warning: the hub's team roster was not accepted: %v\n", err)
			case v == 0:
				fmt.Fprintln(stdout, "note: no signed team roster on the hub yet; high-risk approvals need one (an admin signs it under Team)")
			default:
				fmt.Fprintf(stdout, "pinned team roster v%d\n", v)
			}
		}
	}
	fmt.Fprintf(stdout, "linked to %s as %s (device %s)\nrestart the daemon to connect: owlid service install\n", link.URL, link.User, link.DeviceID)
	return ExitOK
}

// runLogout removes this machine's hub link (an admin can also revoke the
// device on the hub, which stops its token immediately).
func runLogout(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: owlid logout")
		return ExitUsage
	}
	dir, err := paths.Dir()
	if err != nil {
		fmt.Fprintf(stderr, "owlid logout: %v\n", err)
		return ExitError
	}
	if err := os.Remove(hubclient.File(dir)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stdout, "this machine is not linked to a hub")
			return ExitOK
		}
		fmt.Fprintf(stderr, "owlid logout: %v\n", err)
		return ExitError
	}
	fmt.Fprintln(stdout, "unlinked from the hub; restart the daemon: owlid service install")
	return ExitOK
}

// hubChannel connects the daemon to its hub, if this device is enrolled:
// routed escalations go there, and so do away-mode notifications.
func hubChannel(ctx context.Context, d *daemon.Daemon, dir string, store *audit.Store, log *slog.Logger) (notify.Named, bool) {
	link, err := hubclient.Load(dir)
	if err != nil {
		log.Error("hub link", "err", err)
		return notify.Named{}, false
	}
	if link == nil {
		return notify.Named{}, false
	}
	c, err := hubclient.New(link)
	if err != nil {
		log.Error("hub link", "err", err)
		return notify.Named{}, false
	}
	t, err := trust.Open(dir, link.URL)
	if err != nil {
		log.Error("pinned team roster", "err", err)
		return notify.Named{}, false
	}
	c.UseTrust(t)
	d.SetHub(c)
	go c.Run(ctx, log, d.ResolveFromHub)
	go d.WatchToolIntegrity(ctx)
	go d.WatchPosture(ctx)
	c.OnControls(d.ApplyControls)
	c.OnRosterChange(d.RosterChanged)
	go c.WatchProfile(ctx, log, dir)
	go d.ReportUsage(ctx, c)
	go d.ReportTokens(ctx, c)
	go c.WatchCatalog(ctx, log, func(cat gateway.CompanyCatalog) { d.ApplyCatalog(ctx, cat) },
		func(bc bundles.Context) { d.ApplyContext(ctx, bc) })
	if reg := d.Agents(); reg != nil { // a gateway for autonomous agents: report them, apply suspensions
		go c.WatchAgents(ctx, log, reg)
	}
	c.ReportAudit(ctx, store, log)
	log.Info("connected to hub", "url", link.URL, "user", link.User, "device", link.DeviceID)
	return notify.Named{Name: "hub", Channel: c}, true
}
