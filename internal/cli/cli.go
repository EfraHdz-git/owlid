// Package cli dispatches owlid subcommands.
package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/version"
)

// Process exit codes shared by all subcommands.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

type command struct {
	name    string
	summary string
	// phase is the roadmap phase that delivers the command; 0 means implemented.
	phase int
	run   func(args []string, stdout, stderr io.Writer) int
}

func commands() []command {
	return []command{
		{name: "version", summary: "Print build information (--json for machine output)", run: runVersion},
		{name: "hook", summary: "Hook adapter invoked by an agent: owlid hook claude-code", run: runHook},
		{name: "daemon", summary: "Run the per-user supervision daemon (foreground)", run: runDaemon},
		{name: "init", summary: "Install Owlid hooks for an agent: owlid init claude-code", run: runInit},
		{name: "mcp", summary: "MCP gateway for agents: owlid mcp install claude-code, owlid mcp check", run: runMCP},
		{name: "uninstall", summary: "Remove Owlid hooks for an agent", run: runUninstall},
		{name: "audit", summary: "Verify or tail the local audit log", run: runAudit},
		{name: "status", summary: "Show daemon, mode, notifier and open approvals", run: runStatus},
		{name: "auto", summary: "Follow presence: away after idle time, desk when you are back (default)", run: runMode(config.ModeAuto)},
		{name: "away", summary: "Force away: escalations go to your phone, parked if unanswered", run: runMode(config.ModeAway)},
		{name: "desk", summary: "Force desk: escalations go to the agent's own prompt", run: runMode(config.ModeDesk)},
		{name: "approvals", summary: "List waiting and parked approvals", run: runApprovals},
		{name: "approve", summary: "Approve a request: owlid approve <id>", run: runResolve(true)},
		{name: "deny", summary: "Deny a request: owlid deny <id>", run: runResolve(false)},
		{name: "resume", summary: "Resume agent sessions the circuit breaker paused: owlid resume [session]", run: runResume},
		{name: "notify", summary: "Set up or test notifications (ntfy, WhatsApp)", run: runNotify},
		{name: "service", summary: "Start the daemon at logon: install, uninstall, status", run: runService},
		{name: "tray", summary: "Show Owlid in the notification area (Windows, Linux): status, approvals, mode", run: runTray},
		{name: "ui", summary: "Open the local web UI (approvals, activity, sessions, policy tester)", run: runUI},
		{name: "profile", summary: "Choose a policy profile: admin, staff, senior, junior", run: runProfile},
		{name: "doctor", summary: "Check health (exit 0 healthy, 1 degraded, 2 unhealthy)", run: runDoctor},
		{name: "policy", summary: "Test and validate policies: owlid policy test \"<cmd>\"", run: runPolicy},
		{name: "replay", summary: "Re-run recorded tool calls through the current policy", run: runReplay},
		{name: "run", summary: "Launch a command under launch-time policy: owlid run [--wait] -- <cmd>", run: runRun},
		{name: "shim", summary: "Manage PATH shims for tools without hooks: add, remove, list, dir", run: runShim},
		{name: "login", summary: "Link this machine to an Owlid hub: owlid login https://hub.example.com", run: runLogin},
		{name: "logout", summary: "Unlink this machine from its hub", run: runLogout},
		{name: "tokens", summary: "Tokens and list-price cost of your agents on this machine: owlid tokens --by model", run: runTokens},
		{name: "backup", summary: "Copies of agent conversations and memory; restore one: owlid backup list", run: runBackup},
		{name: "agents", summary: "Register autonomous agents for the agent API: owlid agents add invoice-bot --owner maria", run: runAgents},
		{name: "admin", summary: "Admin tasks on your own machine: owlid admin sign roster", run: runAdmin},
		{name: "hub", summary: "Run and administer an Owlid hub server: owlid hub serve", run: runHub},
	}
}

// Main is the process entry point: a Windows shim (a copy of this binary
// named after a tool, see shim.go) runs `owlid run`; otherwise argv[1:] is
// a subcommand.
func Main(argv []string, stdout, stderr io.Writer) int {
	if self, err := os.Executable(); err == nil {
		if code, ok := shimMain(self, argv[1:], stdout, stderr); ok {
			return code
		}
	}
	return Run(argv[1:], stdout, stderr)
}

// Run executes the subcommand named by args[0] and returns the exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || isHelp(args[0]) {
		usage(stdout)
		return ExitOK
	}
	cmds := commands()
	i := slices.IndexFunc(cmds, func(c command) bool { return c.name == args[0] })
	if i < 0 {
		fmt.Fprintf(stderr, "owlid: unknown command %q\n\n", args[0])
		usage(stderr)
		return ExitUsage
	}
	c := cmds[i]
	if c.run == nil {
		fmt.Fprintf(stderr, "owlid %s: not implemented yet (planned for roadmap phase %d, see docs/ROADMAP.md)\n", c.name, c.phase)
		return ExitError
	}
	return c.run(args[1:], stdout, stderr)
}

func isHelp(arg string) bool {
	return arg == "help" || arg == "-h" || arg == "--help"
}

func usage(w io.Writer) {
	var b strings.Builder
	b.WriteString("Owlid supervises AI coding agents: rules decide the obvious, humans approve what is risky.\n\n")
	b.WriteString("Usage: owlid <command> [arguments]\n\nCommands:\n")
	for _, c := range commands() {
		status := ""
		if c.run == nil {
			status = fmt.Sprintf(" (phase %d)", c.phase)
		}
		fmt.Fprintf(&b, "  %-10s %s%s\n", c.name, c.summary, status)
	}
	b.WriteString("\nDocs: https://github.com/EfraHdz-git/owlid/tree/main/docs\n")
	fmt.Fprint(w, b.String())
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	info := version.Get()
	switch {
	case len(args) == 0:
		fmt.Fprintln(stdout, info.String())
	case len(args) == 1 && args[0] == "--json":
		enc := json.NewEncoder(stdout)
		if err := enc.Encode(info); err != nil {
			fmt.Fprintf(stderr, "owlid version: %v\n", err)
			return ExitError
		}
	default:
		fmt.Fprintln(stderr, "usage: owlid version [--json]")
		return ExitUsage
	}
	return ExitOK
}
