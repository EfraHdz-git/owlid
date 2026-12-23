package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"text/tabwriter"

	"github.com/EfraHdz-git/owlid/internal/agentapi"
	"github.com/EfraHdz-git/owlid/internal/agents"
	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/daemon"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

const agentsUsage = `usage: owlid agents [list]
       owlid agents add <id> --owner <person> [--process <name>] [--description <text>]
       owlid agents rotate <id>
       owlid agents disable <id> | enable <id> | remove <id>

Autonomous agents (workflows, bots, agent frameworks on servers) call
Owlid's agent API instead of a coding agent's hook. Each one is registered
with the person accountable for it and the business process it runs in, and
gets an API key: shown once, stored only as a hash. Policies can match an
agent (principal) and its process; every decision is audited with both.

Turn the API on in config.yaml, then restart the daemon:

  agent_api:
    addr: 127.0.0.1:7341      # other addresses need tls_cert and tls_key

See docs/deploy/agents.md.`

func runAgents(args []string, stdout, stderr io.Writer) int {
	cmd := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	dir, err := paths.Ensure()
	if err != nil {
		fmt.Fprintf(stderr, "owlid agents: %v\n", err)
		return ExitError
	}
	reg := agents.Open(agents.File(dir))
	switch cmd {
	case "list":
		return agentsList(reg, stdout, stderr)
	case "add":
		return agentsAdd(reg, args, stdout, stderr)
	case "rotate", "disable", "enable", "remove":
		if len(args) != 1 {
			fmt.Fprintln(stderr, agentsUsage)
			return ExitUsage
		}
		return agentsChange(reg, cmd, args[0], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, agentsUsage)
		return ExitOK
	}
	fmt.Fprintln(stderr, agentsUsage)
	return ExitUsage
}

func agentsList(reg *agents.Registry, stdout, stderr io.Writer) int {
	list, err := reg.List()
	if err != nil {
		fmt.Fprintf(stderr, "owlid agents: %v\n", err)
		return ExitError
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "No agents registered. Add one: owlid agents add <id> --owner <person>")
		return ExitOK
	}
	w := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tOWNER\tPROCESS\tKEY\tSTATE\tCREATED")
	for _, a := range list {
		state := "enabled"
		switch why := reg.HubSuspension(a.ID); {
		case a.Disabled:
			state = "disabled"
		case why != "":
			state = "suspended by the hub: " + why
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t...%s\t%s\t%s\n", a.ID, a.Owner, dash(a.Process), a.KeyHint, state, a.Created.Local().Format("2006-01-02"))
	}
	_ = w.Flush()
	return ExitOK
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func agentsAdd(reg *agents.Registry, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(stderr, agentsUsage)
		return ExitUsage
	}
	a := agents.Agent{ID: args[0]}
	fs := flag.NewFlagSet("agents add", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&a.Owner, "owner", "", "")
	fs.StringVar(&a.Process, "process", "", "")
	fs.StringVar(&a.Description, "description", "", "")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, agentsUsage)
		return ExitUsage
	}
	key, err := reg.Add(a)
	if err != nil {
		fmt.Fprintf(stderr, "owlid agents: %v\n", err)
		return ExitError
	}
	printKey(stdout, a.ID, key)
	return ExitOK
}

func printKey(stdout io.Writer, id, key string) {
	fmt.Fprintf(stdout, "Agent %s registered. Its API key (shown once; Owlid keeps only a hash):\n\n  %s\n\n", id, key)
	fmt.Fprintln(stdout, "Store it in the agent's secret store, never in code or a repository. It sends it as")
	fmt.Fprintln(stdout, "Authorization: Bearer <key>. Replace it any time with: owlid agents rotate "+id)
}

func agentsChange(reg *agents.Registry, cmd, id string, stdout, stderr io.Writer) int {
	var err error
	switch cmd {
	case "rotate":
		var key string
		if key, err = reg.Rotate(id); err == nil {
			printKey(stdout, id, key)
			fmt.Fprintln(stdout, "The old key stopped working.")
		}
	case "disable":
		if err = reg.SetDisabled(id, true); err == nil {
			fmt.Fprintf(stdout, "Agent %s disabled: its key is refused from now on.\n", id)
		}
	case "enable":
		if err = reg.SetDisabled(id, false); err == nil {
			fmt.Fprintf(stdout, "Agent %s enabled.\n", id)
		}
	case "remove":
		if err = reg.Remove(id); err == nil {
			fmt.Fprintf(stdout, "Agent %s removed. Its audit history stays.\n", id)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "owlid agents: %s: %v\n", id, err)
		return ExitError
	}
	return ExitOK
}

// startAgentAPI serves autonomous agents when config.yaml turns it on.
func startAgentAPI(ctx context.Context, d *daemon.Daemon, dir string, log *slog.Logger) {
	cfg, err := config.Load(dir)
	if err != nil || cfg.AgentAPI == nil {
		return
	}
	o := agentapi.Options{Addr: cfg.AgentAPI.Addr, CertFile: cfg.AgentAPI.TLSCert, KeyFile: cfg.AgentAPI.TLSKey}
	reg := d.Agents()
	if reg == nil {
		reg = agents.Open(agents.File(dir))
	}
	api := agentapi.New(ctx, d, reg, log)
	go func() {
		if err := api.ListenAndServe(ctx, o); err != nil {
			log.Error("agent API stopped", "err", err, "addr", o.Addr)
		}
	}()
	log.Info("agent API listening", "addr", o.Addr, "tls", o.CertFile != "")
}
