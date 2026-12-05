package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/EfraHdz-git/owlid/internal/daemon"
	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/ipc"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

// trustCompanyServer handles `owlid mcp trust <server>` for a company server
// that runs a program: it shows the exact command the hub asked for and
// records the developer's yes for that command only. A changed command
// needs a new yes. It reports whether server was such a company server.
func trustCompanyServer(server string, stdout, stderr io.Writer) (bool, int) {
	resp, err := callDaemon(ipc.Request{Type: ipc.TypeCatalog})
	if err != nil {
		return false, 0 // no daemon: not a company server we can see
	}
	var listing gateway.CompanyListing
	if json.Unmarshal(resp.Catalog, &listing) != nil {
		return false, 0
	}
	var pending *gateway.PendingCommand
	for _, s := range listing.Servers {
		if s.Name == server && s.Pending != nil {
			pending = s.Pending
		}
	}
	if pending == nil {
		return false, 0
	}
	fmt.Fprintf(stdout, "Your company's hub lists %q, which runs this program on your machine:\n\n  %s %s\n\n", server,
		pending.Command, strings.Join(pending.Args, " "))
	fmt.Fprint(stdout, "Allow it to run here? Only this exact command is allowed; a change asks again. [y/N] ")
	answer, _ := bufio.NewReader(stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		fmt.Fprintln(stdout, "not allowed")
		return true, ExitOK
	}
	dir, err := paths.Dir()
	if err != nil {
		fmt.Fprintf(stderr, "owlid mcp trust: %v\n", err)
		return true, ExitError
	}
	file := daemon.CompanyTrustFile(dir)
	allowed := map[string]string{}
	if data, err := os.ReadFile(file); err == nil {
		_ = json.Unmarshal(data, &allowed)
	}
	allowed[server] = pending.Digest
	data, _ := json.MarshalIndent(allowed, "", "  ")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		fmt.Fprintf(stderr, "owlid mcp trust: %v\n", err)
		return true, ExitError
	}
	if _, err := callDaemon(ipc.Request{Type: ipc.TypeTrusted}); err != nil {
		fmt.Fprintf(stderr, "owlid mcp trust: allowed, but the daemon did not start it: %v\n", err)
		return true, ExitError
	}
	fmt.Fprintf(stdout, "allowed: %s starts now\n", server)
	return true, ExitOK
}
