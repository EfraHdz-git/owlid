package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/EfraHdz-git/owlid/internal/adapter/antigravity"
	"github.com/EfraHdz-git/owlid/internal/adapter/claudecode"
	"github.com/EfraHdz-git/owlid/internal/adapter/codex"
	"github.com/EfraHdz-git/owlid/internal/adapter/copilot"
	"github.com/EfraHdz-git/owlid/internal/adapter/cursor"
	"github.com/EfraHdz-git/owlid/internal/agents"
	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/backup"
	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/daemon"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/hubclient"
	"github.com/EfraHdz-git/owlid/internal/ipc"
	"github.com/EfraHdz-git/owlid/internal/notify"
	"github.com/EfraHdz-git/owlid/internal/paths"
	"github.com/EfraHdz-git/owlid/internal/policy"
	"github.com/EfraHdz-git/owlid/internal/presence"
	"github.com/EfraHdz-git/owlid/internal/tokens"
	"github.com/EfraHdz-git/owlid/internal/ui"
)

// stdin is replaceable in tests.
var stdin io.Reader = os.Stdin

const defaultHookTimeout = 600 // seconds; must match the agent's hook timeout

// hookAdapter translates one agent's hook protocol.
type hookAdapter struct {
	parse    func(io.Reader, time.Time) (*event.ToolCall, error)
	render   func(io.Writer, *event.ToolCall, *event.Decision) error
	notGated error
}

// ignoreCall adapts renderers that do not need the tool call.
func ignoreCall(f func(io.Writer, *event.Decision) error) func(io.Writer, *event.ToolCall, *event.Decision) error {
	return func(w io.Writer, _ *event.ToolCall, d *event.Decision) error { return f(w, d) }
}

var hookAdapters = map[string]hookAdapter{
	string(event.AgentClaudeCode):  {claudecode.Parse, claudecode.Render, claudecode.ErrNotGated},
	string(event.AgentCodex):       {codex.Parse, ignoreCall(codex.Render), codex.ErrNotGated},
	string(event.AgentCursor):      {cursor.Parse, cursor.Render, cursor.ErrNotGated},
	string(event.AgentAntigravity): {antigravity.Parse, antigravity.Render, antigravity.ErrNotGated},
	string(event.AgentCopilot):     {copilot.Parse, copilot.Render, copilot.ErrNotGated},
}

// runHook is invoked by the agent for every tool call. It must never break
// the agent: bad input is reported on stderr and the call is left to the
// agent's own permission system.
func runHook(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	timeout := fs.Int("timeout", defaultHookTimeout, "")
	var a hookAdapter
	ok := len(args) > 0
	if ok {
		a, ok = hookAdapters[args[0]]
	}
	if !ok || fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: owlid hook <claude-code|codex|cursor|antigravity|copilot> [--timeout seconds]")
		return ExitUsage
	}
	tc, err := a.parse(skipBOM(stdin), time.Now())
	if errors.Is(err, a.notGated) {
		return ExitOK
	}
	if err != nil {
		fmt.Fprintf(stderr, "owlid hook: %v\n", err)
		return ExitOK
	}

	var dec *event.Decision
	if gatewayCall(tc) {
		// Owlid's own MCP gateway decides, audits and (if needed) parks this
		// call; asking here as well would ask the person twice.
		dec = &event.Decision{ToolCallID: tc.ID, Outcome: event.OutcomeAllow, DecidedBy: event.DecidedByRules,
			Reason: "Owlid: checked by the Owlid MCP gateway"}
	} else if dec, err = askDaemon(tc, *timeout); err != nil {
		dec = offlineDecision(tc)
	}
	if err := a.render(stdout, tc, dec); err != nil {
		fmt.Fprintf(stderr, "owlid hook: %v\n", err)
	}
	return ExitOK
}

// gatewayCall reports a call to a tool behind Owlid's MCP gateway (the agent
// registered it as the "owlid" server). Trust assumption: that name points
// at the Owlid binary; `owlid doctor` checks it.
func gatewayCall(tc *event.ToolCall) bool {
	return tc.Kind == event.KindMCP && strings.HasPrefix(tc.Tool, "mcp__"+gateway.ServerName+"__")
}

// skipBOM drops a UTF-8 byte order mark, which Windows PowerShell 5.1 adds
// when it pipes text to a program. A hook must never fail on it: a failed
// hook runs the tool unsupervised in Codex and blocks it in Cursor.
func skipBOM(r io.Reader) io.Reader {
	br := bufio.NewReader(r)
	if b, err := br.Peek(3); err == nil && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		_, _ = br.Discard(3)
	}
	return br
}

// askDaemon gives the daemon the agent's whole hook budget minus a margin,
// so the hook can never give up before the daemon answers.
func askDaemon(tc *event.ToolCall, timeoutSec int) (*event.Decision, error) {
	dir, err := supervisedDir()
	if err != nil {
		return nil, err
	}
	budget := time.Duration(timeoutSec)*time.Second - 5*time.Second
	budget = max(budget, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	resp, err := ipc.Call(ctx, paths.Socket(dir), ipc.Request{Type: ipc.TypeDecide, ToolCall: tc})
	if err != nil {
		return nil, err
	}
	if resp.Decision == nil {
		return nil, errors.New("daemon returned no decision")
	}
	return resp.Decision, nil
}

// offlineDecision applies only critical rules when the daemon is unreachable.
// Anything they do not deny is left to the agent's own permission system
// (nil), never silently allowed.
func offlineDecision(tc *event.ToolCall) *event.Decision {
	p, _ := policy.LoadBestEffort(policy.LayerPaths(tc.Cwd)...)
	v := policy.NewEvaluator(policy.CriticalOnly(p)).Evaluate(tc)
	base := event.Decision{ToolCallID: tc.ID, RuleID: v.RuleID, Tier: v.Tier, DecidedBy: event.DecidedBySnapshot}
	switch v.Decision {
	case policy.Deny:
		base.Outcome = event.OutcomeDeny
		base.Reason = fmt.Sprintf("Owlid blocked this (daemon offline): %s (rule %s)", v.Message, v.RuleID)
	case policy.Escalate:
		base.Outcome = event.OutcomeAsk
		base.Reason = fmt.Sprintf("Owlid (daemon offline): %s (rule %s)", v.Message, v.RuleID)
	default:
		return nil
	}
	return &base
}

func runDaemon(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	logFile := fs.String("log", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: owlid daemon [--log file]")
		return ExitUsage
	}
	logOut := stderr
	if *logFile != "" { // background instances (autostart) have no console
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "owlid daemon: %v\n", err)
			return ExitError
		}
		defer func() { _ = f.Close() }()
		logOut = f
	}
	log := slog.New(slog.NewTextHandler(logOut, nil))
	dir, err := paths.Ensure()
	if err != nil {
		log.Error("state directory", "err", err)
		return ExitError
	}
	key, err := audit.LoadOrCreateKey(paths.DeviceKey(dir))
	if err != nil {
		log.Error("device key", "err", err)
		return ExitError
	}
	store, err := audit.Open(paths.AuditDB(dir), key)
	if err != nil {
		log.Error("audit log", "err", err)
		return ExitError
	}
	defer func() { _ = store.Close() }()

	sock := paths.Socket(dir)
	l, err := ipc.Listen(sock)
	if err != nil {
		log.Error("cannot listen", "socket", sock, "err", err)
		return ExitError
	}
	defer func() { _ = os.Remove(sock) }() // best effort; Listen clears stale sockets anyway

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d := daemon.New(store, log)
	d.SetPresence(presence.System(), 0)
	if ts, err := tokens.Open(filepath.Join(dir, "tokens.db")); err != nil {
		log.Warn("token usage off", "err", err)
	} else {
		defer func() { _ = ts.Close() }()
		d.SetTokens(ts)
		go d.WatchTokens(ctx)
	}
	startBackups(ctx, d, dir, log)
	if cfg, err := config.Load(dir); err == nil && cfg.AgentAPI != nil {
		d.SetAgents(agents.Open(agents.File(dir))) // before the hub link, which syncs it
	}
	enableNotifier(ctx, d, dir, store, log)
	startUI(ctx, d, store, dir, log)
	startAgentAPI(ctx, d, dir, log)
	log.Info("owlid daemon listening", "socket", sock, "state", dir)
	if err := ipc.Serve(ctx, l, d.Handle); err != nil {
		log.Error("serve", "err", err)
		return ExitError
	}
	log.Info("owlid daemon stopped")
	return ExitOK
}

// startBackups keeps copies of agent conversations, memory and rules
// unless config.yaml turns them off.
func startBackups(ctx context.Context, d *daemon.Daemon, dir string, log *slog.Logger) {
	cfg, err := config.Load(dir)
	if err != nil || !cfg.BackupOn() {
		return
	}
	bs, err := backup.Open(cfg.BackupDir(dir))
	if err != nil {
		log.Warn("context backups off", "err", err)
		return
	}
	go func() {
		defer func() { _ = bs.Close() }()
		d.WatchBackups(ctx, bs, cfg.BackupKeepDays())
	}()
}

// enableNotifier turns on away mode support when config.yaml configures a
// notifier. A broken config leaves the daemon in desk-only mode.
func enableNotifier(ctx context.Context, d *daemon.Daemon, dir string, store *audit.Store, log *slog.Logger) {
	cfg, err := config.Load(dir)
	if err != nil {
		log.Error("config invalid; remote approvals disabled", "err", err)
		return
	}
	d.SetPresence(presence.System(), cfg.Away())
	d.SetPromptIdle(cfg.Prompt())
	channels := buildChannels(cfg, d.Machine(), dir, true)
	if cfg.WhatsApp != nil && !channels.Has("whatsapp") {
		log.Info("WhatsApp from this machine is off while it is linked to a hub: the hub sends it, with the lead agent's explanation")
	}
	if h, ok := hubChannel(ctx, d, dir, store, log); ok {
		channels = append(channels, h)
	}
	if len(channels) == 0 {
		log.Info("no notifier configured; escalations use the agent's prompt (see `owlid notify setup`)")
		return
	}
	m := approval.NewManager(channels)
	if err := m.Persist(filepath.Join(dir, "approvals.json")); err != nil {
		log.Warn("parked requests from before this start could not be loaded", "err", err)
	}
	d.EnableApprovals(m, channels.Names(), cfg.Hold(), dir)
	if cfg.Ntfy != nil { // ntfy is the channel that carries replies back today
		n := notify.NewNtfy(*cfg.Ntfy, d.Machine())
		go n.Listen(ctx, log, func(id string, approved bool) {
			if err := d.Resolve(id, approved, "ntfy", event.SurfaceNtfy); err != nil {
				log.Warn("ignored ntfy reply", "id", id, "err", err)
			}
		})
	}
	log.Info("remote approvals enabled", "notifiers", channels.Names(), "hold", cfg.Hold())
}

// buildChannels returns the notifiers config.yaml sets up. With daemon
// set, WhatsApp is left out while this machine is linked to a hub: the
// hub sends it to the people who may decide, with the lead agent's plain
// explanation, so the device would only send a second, plainer copy.
func buildChannels(cfg *config.Config, machine, dir string, daemon bool) notify.Multi {
	var m notify.Multi
	if cfg.Ntfy != nil {
		m = append(m, notify.Named{Name: "ntfy", Channel: notify.NewNtfy(*cfg.Ntfy, machine)})
	}
	if cfg.WhatsApp != nil {
		link, err := hubclient.Load(dir)
		linked := err == nil && link != nil && link.URL != ""
		if daemon && linked {
			return m
		}
		wa := notify.NewWhatsApp(*cfg.WhatsApp, machine)
		if linked {
			base := strings.TrimRight(link.URL, "/")
			wa.ReviewURL = func(id string) string { return base + "/r/" + id }
		}
		m = append(m, notify.Named{Name: "whatsapp", Channel: wa})
	}
	return m
}

// startUI serves the local web UI on loopback unless ui_port is -1.
func startUI(ctx context.Context, d *daemon.Daemon, store *audit.Store, dir string, log *slog.Logger) {
	port := ui.DefaultPort
	if cfg, err := config.Load(dir); err == nil && cfg.UIPort != 0 {
		port = cfg.UIPort
	}
	if port < 0 {
		return
	}
	srv, err := ui.New(d, store, dir, port, log)
	if err != nil {
		log.Error("local UI", "err", err)
		return
	}
	d.SetUIURL(srv.URL())
	go func() {
		if err := srv.Serve(ctx); err != nil {
			log.Error("local UI stopped", "err", err, "port", port)
		}
	}()
	log.Info("local UI available; open it with `owlid ui`", "port", port)
}

func hostname() string {
	h, _ := os.Hostname()
	return h
}

// supervisedDir is the state directory whose daemon supervises this call.
// OWLID_HOME can come from the agent's environment, which a repository's
// settings can set: pointed at a folder with no daemon, it would leave the
// agent with only the critical rules. When that folder has no running
// daemon but the default one does, the default daemon supervises.
func supervisedDir() (string, error) {
	dir, err := paths.Dir()
	if err != nil || os.Getenv(paths.EnvHome) == "" || daemonRunning(dir) {
		return dir, err
	}
	home, herr := os.UserHomeDir()
	if herr != nil {
		return dir, nil
	}
	if def := filepath.Join(home, ".owlid"); def != dir && daemonRunning(def) {
		fmt.Fprintln(os.Stderr, "owlid: OWLID_HOME="+dir+" has no running daemon; using the default one in "+def)
		return def, nil
	}
	return dir, nil
}
