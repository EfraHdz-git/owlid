package cli

import (
	"context"
	"fmt"
	"io"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/paths"
	"github.com/EfraHdz-git/owlid/internal/version"
)

func pinStore() (*gateway.PinStore, error) {
	dir, err := paths.Dir()
	if err != nil {
		return nil, err
	}
	return &gateway.PinStore{Path: filepath.Join(dir, "mcp-pins.json")}, nil
}

// mcpReview prints every quarantined tool definition with its reason and,
// for a change, the approved description next to the new one.
func mcpReview(stdout, stderr io.Writer) int {
	ps, err := pinStore()
	if err != nil {
		fmt.Fprintf(stderr, "owlid mcp: %v\n", err)
		return ExitError
	}
	f, err := ps.Load()
	if err != nil {
		fmt.Fprintf(stderr, "owlid mcp: %v\n", err)
		return ExitError
	}
	servers := make([]string, 0, len(f.Servers))
	for s := range f.Servers {
		servers = append(servers, s)
	}
	sort.Strings(servers)
	n := 0
	for _, s := range servers {
		sp := f.Servers[s]
		names := make([]string, 0, len(sp.Pending))
		for t := range sp.Pending {
			names = append(names, t)
		}
		sort.Strings(names)
		for _, t := range names {
			p := sp.Pending[t]
			n++
			fmt.Fprintf(stdout, "%s / %s  (held since %s)\n  why: %s\n", s, t, p.Seen.Local().Format(time.DateTime), p.Reason)
			if p.Previous != "" {
				fmt.Fprintf(stdout, "  approved description: %s\n", p.Previous)
			}
			fmt.Fprintf(stdout, "  new description:      %s\n\n", p.Description)
		}
	}
	if n == 0 {
		fmt.Fprintln(stdout, "no MCP tools are waiting for review")
		return ExitOK
	}
	fmt.Fprintln(stdout, "accept with: owlid mcp trust <server> [tool ...]   (agents cannot run this: it needs you)")
	return ExitOK
}

// mcpTrust accepts a server's current tool definitions (all, or the named
// ones). A held definition is accepted only if the server still sends the
// one that was reviewed.
func mcpTrust(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: owlid mcp trust <server> [tool ...]   (a company server that runs a program: review and allow it)")
		return ExitUsage
	}
	server, names := args[0], args[1:]
	if len(names) == 0 {
		if handled, code := trustCompanyServer(server, stdout, stderr); handled {
			return code
		}
	}
	path, err := mcpConfigPath()
	if err != nil {
		fmt.Fprintf(stderr, "owlid mcp: %v\n", err)
		return ExitError
	}
	cfg, err := gateway.LoadConfig(path)
	if err != nil {
		fmt.Fprintf(stderr, "owlid mcp: %v\n", err)
		return ExitError
	}
	s, ok := cfg.Servers[server]
	if !ok {
		fmt.Fprintf(stderr, "owlid mcp: no server %q in %s\n", server, path)
		return ExitError
	}
	tools, err := listTools(s)
	if err != nil {
		fmt.Fprintf(stderr, "owlid mcp: %s: %v\n", server, err)
		return ExitError
	}
	ps, err := pinStore()
	if err != nil {
		fmt.Fprintf(stderr, "owlid mcp: %v\n", err)
		return ExitError
	}
	by := "local user"
	if u, err := user.Current(); err == nil {
		by = u.Username
	}
	var trusted, refused []string
	err = ps.Update(func(f *gateway.PinFile) bool {
		accept := tools[:0:0]
		for _, t := range tools {
			if len(names) > 0 && !contains(names, t.Name) {
				continue
			}
			if sp := f.Servers[server]; sp != nil {
				if p, held := sp.Pending[t.Name]; held && p.Hash != gateway.ToolHash(t) {
					refused = append(refused, t.Name)
					continue
				}
			}
			accept = append(accept, t)
		}
		trusted = f.Trust(server, accept, nil, by, time.Now())
		return len(trusted) > 0
	})
	if err != nil {
		fmt.Fprintf(stderr, "owlid mcp: %v\n", err)
		return ExitError
	}
	for _, t := range trusted {
		fmt.Fprintf(stdout, "trusted %s / %s\n", server, t)
	}
	for _, t := range refused {
		fmt.Fprintf(stdout, "NOT trusted %s / %s: it changed again since it was held; run `owlid mcp review` again\n", server, t)
	}
	switch {
	case len(trusted) > 0:
		fmt.Fprintln(stdout, "agents see the change in their next session")
	case len(refused) == 0:
		fmt.Fprintln(stdout, "nothing to trust (check the tool names)")
	}
	return ExitOK
}

func listTools(s gateway.Server) ([]*mcp.Tool, error) {
	t, err := s.Transport()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "owlid-trust", Version: version.Version}, nil).Connect(ctx, t, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cs.Close() }()
	var out []*mcp.Tool
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		out = append(out, tool)
	}
	return out, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
