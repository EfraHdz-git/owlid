package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/ipc"
	"github.com/EfraHdz-git/owlid/internal/monitor"
	"github.com/EfraHdz-git/owlid/internal/posture"
)

const mcpUsage = `usage:
  owlid mcp [--agent claude-code] [--timeout 600]   run the MCP gateway on stdio (agents start it)
  owlid mcp check                                   start every configured server and list its tools
  owlid mcp review                                  show tools held for review (changed or suspicious)
  owlid mcp trust <server> [tool ...]               accept the reviewed definitions
  owlid mcp install <claude-code|codex|cursor|antigravity|copilot> [--dry-run]
  owlid mcp uninstall <claude-code|codex|cursor|antigravity|copilot> [--dry-run]

Servers are configured in ~/.owlid/mcp.yaml:
  servers:
    github:
      url: https://api.githubcopilot.com/mcp/
      headers: {Authorization: "Bearer ${GITHUB_TOKEN}"}
    files:
      command: npx
      args: ["-y", "@modelcontextprotocol/server-filesystem", "C:/work"]
Every tool call goes through Owlid's policy, approvals and audit.`

func mcpConfigPath() (string, error) {
	dir, err := supervisedDir() // a dead OWLID_HOME must not choose the servers
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "mcp.yaml"), nil
}

func runMCP(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "check":
			return mcpCheck(stdout, stderr)
		case "review":
			return mcpReview(stdout, stderr)
		case "trust":
			return mcpTrust(args[1:], stdout, stderr)
		case "install", "uninstall":
			return mcpInstall(args[0] == "install", args[1:], stdout, stderr)
		case "-h", "--help", "help":
			fmt.Fprintln(stdout, mcpUsage)
			return ExitOK
		}
	}
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	agent := fs.String("agent", "", "")
	timeout := fs.Int("timeout", defaultHookTimeout, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, mcpUsage)
		return ExitUsage
	}
	return mcpServe(event.Agent(*agent), *timeout, stderr)
}

// gatewayDecider asks the daemon, or applies the local policy when it is down.
func gatewayDecider(timeout int) gateway.Decider {
	return func(_ context.Context, tc *event.ToolCall) *event.Decision {
		dec, err := askDaemon(tc, timeout)
		if err != nil {
			return offlineDecision(tc)
		}
		return dec
	}
}

func newGateway(agent event.Agent, timeout int, log *slog.Logger) (*gateway.Gateway, *gateway.Config, error) {
	path, err := mcpConfigPath()
	if err != nil {
		return nil, nil, err
	}
	cfg, err := gateway.LoadConfig(path)
	if err != nil {
		return nil, nil, err
	}
	cwd, _ := os.Getwd()
	pins, err := pinStore()
	if err != nil {
		return nil, nil, err
	}
	return gateway.New(gateway.Options{Agent: agent, Cwd: cwd, Decide: gatewayDecider(timeout), Log: log, Pins: pins, Company: daemonCompany{timeout},
		Signal: sendSignals}), cfg, nil
}

// mcpServe runs the gateway for one agent session. Logs go to stderr, which
// agents keep in their MCP logs; stdout carries the protocol.
func mcpServe(agent event.Agent, timeout int, stderr io.Writer) int {
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if agent == "" || !agent.Valid() {
		agent = event.AgentMCP
	}
	g, cfg, err := newGateway(agent, timeout, log)
	if err != nil {
		fmt.Fprintf(stderr, "owlid mcp: %v\n", err)
		return ExitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	g.SyncCompany(ctx) // company names win over personal servers with the same name
	g.ConnectAll(ctx, cfg)
	if err := g.Serve(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		fmt.Fprintf(stderr, "owlid mcp: %v\n", err)
		return ExitError
	}
	return ExitOK
}

func mcpCheck(stdout, stderr io.Writer) int {
	g, cfg, err := newGateway(event.AgentMCP, defaultHookTimeout, slog.New(slog.DiscardHandler))
	if err != nil {
		fmt.Fprintf(stderr, "owlid mcp: %v\n", err)
		return ExitError
	}
	defer g.Close()
	if len(cfg.Names()) == 0 {
		p, _ := mcpConfigPath()
		fmt.Fprintf(stdout, "no MCP servers configured in %s\n\n%s\n", p, mcpUsage)
		return ExitOK
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	errs := g.ConnectAll(ctx, cfg)
	tools, held := g.Tools(), g.Held()
	code := ExitOK
	for _, name := range cfg.Names() {
		if err := errs[name]; err != nil {
			fmt.Fprintf(stdout, "%-16s FAILED  %v\n", name, err)
			code = ExitError
			continue
		}
		fmt.Fprintf(stdout, "%-16s ok      %d tools: %s\n", name, len(tools[name]), strings.Join(tools[name], ", "))
		for tool, why := range held[name] {
			fmt.Fprintf(stdout, "%-16s HELD    %s: %s\n", "", tool, why)
		}
	}
	if len(held) > 0 {
		fmt.Fprintln(stdout, "\nheld tools are hidden from agents until you review them: owlid mcp review")
	}
	return code
}

// mcpInstall registers (or removes) the gateway with an agent, through the
// agent's own CLI when it has one, so its config format stays its business.
func mcpInstall(install bool, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dry := fs.Bool("dry-run", false, "")
	exe, _ := os.Executable()
	exePath := fs.String("exe", exe, "")
	if len(args) == 0 || fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, mcpUsage)
		return ExitUsage
	}
	agent := args[0]
	gwArgs := []string{"mcp", "--agent", agent}
	run := func(name string, a ...string) int {
		if *dry {
			fmt.Fprintln(stdout, name+" "+strings.Join(quoteAll(a), " "))
			return ExitOK
		}
		cmd := exec.Command(name, a...)
		cmd.Stdout, cmd.Stderr = stdout, stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(stderr, "owlid mcp: %s: %v (is %s on PATH?)\n", name, err, name)
			return ExitError
		}
		return ExitOK
	}
	switch agent {
	case string(event.AgentClaudeCode):
		if !install {
			return run("claude", "mcp", "remove", "--scope", "user", gateway.ServerName)
		}
		return run("claude", append([]string{"mcp", "add", "--scope", "user", gateway.ServerName, "--", *exePath}, gwArgs...)...)
	case string(event.AgentCodex):
		if !install {
			return run("codex", "mcp", "remove", gateway.ServerName)
		}
		return run("codex", append([]string{"mcp", "add", gateway.ServerName, "--", *exePath}, gwArgs...)...)
	case string(event.AgentCursor), string(event.AgentAntigravity), string(event.AgentCopilot):
		home, _ := os.UserHomeDir()
		file := filepath.Join(home, ".cursor", "mcp.json")
		switch agent {
		case string(event.AgentAntigravity):
			file = filepath.Join(home, ".gemini", "settings.json")
		case string(event.AgentCopilot): // Copilot CLI and VS Code's Copilot harness share it
			file = filepath.Join(posture.CopilotHome(home), "mcp-config.json")
		}
		o := &installOpts{agent: agent, settings: file, dryRun: *dry}
		return editJSONFile(o, stdout, stderr, func(root *orderedObject) error {
			servers, err := parseOrdered(root.vals["mcpServers"])
			if err != nil {
				return err
			}
			if install {
				spec := map[string]any{"command": *exePath, "args": gwArgs}
				if agent == string(event.AgentCopilot) {
					spec["type"], spec["tools"] = "local", []string{"*"}
				}
				entry, _ := json.Marshal(spec)
				servers.set(gateway.ServerName, entry)
			} else {
				servers.remove(gateway.ServerName)
			}
			root.set("mcpServers", servers.marshal())
			return nil
		})
	}
	fmt.Fprintln(stderr, mcpUsage)
	return ExitUsage
}

func quoteAll(a []string) []string {
	out := make([]string, len(a))
	for i, s := range a {
		if strings.ContainsAny(s, " \t\"") {
			s = fmt.Sprintf("%q", s)
		}
		out[i] = s
	}
	return out
}

// sendSignals hands the result scan's findings to the daemon, which reports
// them to the hub. Best effort: a daemon that is down never blocks a result.
func sendSignals(fs []monitor.Finding) {
	go func() { _, _ = callDaemon(ipc.Request{Type: ipc.TypeSignals, Findings: fs}) }()
}
