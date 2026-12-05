package daemon

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/ipc"
)

// Company MCP servers run here, not in agents' gateways: the daemon holds
// their credentials, and every forwarded call is decided first.

var companyOnce sync.Mutex

// leaser is a hub that lends company credentials.
type leaser interface {
	Lease(ctx context.Context, server, session string) (map[string]string, time.Time, error)
}

// Company returns the daemon's company server pool.
func (d *Daemon) Company() *gateway.Company {
	companyOnce.Lock()
	defer companyOnce.Unlock()
	if d.company == nil {
		d.company = &gateway.Company{Log: d.log, Trusted: d.companyTrusted}
		if d.stateDir != "" {
			d.company.Pins = &gateway.PinStore{Path: filepath.Join(d.stateDir, "mcp-pins.json")}
		}
	}
	return d.company
}

func (d *Daemon) companyCatalog() ipc.Response {
	data, _ := json.Marshal(d.Company().List())
	return ipc.Response{Catalog: data}
}

// callCompanyTool decides a call (rebuilt from the server, tool and
// arguments, keeping only the caller's agent, session and directory) and
// forwards it when allowed.
func (d *Daemon) callCompanyTool(ctx context.Context, req ipc.Request) ipc.Response {
	if req.Server == "" || req.MCPTool == "" || strings.Contains(req.Server, gateway.Sep) {
		return ipc.Response{Error: "call_tool needs a server and a tool"}
	}
	var agent event.Agent = event.AgentMCP
	session, cwd := "", ""
	if req.ToolCall != nil {
		agent, session, cwd = req.ToolCall.Agent, req.ToolCall.SessionID, req.ToolCall.Cwd
	}
	tc := gateway.MCPToolCall(agent, session, cwd, req.Server, req.MCPTool, req.Args)
	dec := d.Decide(ctx, tc)
	if dec.Outcome != event.OutcomeAllow {
		return ipc.Response{Decision: &dec}
	}
	res, err := d.Company().Call(gateway.WithSession(ctx, session), req.Server, req.MCPTool, req.Args)
	if err != nil {
		return ipc.Response{Decision: &dec, Error: err.Error()}
	}
	if fs := gateway.ScanResult(req.Server, req.MCPTool, res, time.Now()); len(fs) > 0 { // before the result leaves the daemon
		for i := range fs {
			fs[i].Agent, fs[i].SessionID, fs[i].Project = string(agent), session, cwd
			d.log.Warn("tool result scanned", "kind", fs[i].Kind, "server", req.Server, "tool", req.MCPTool)
		}
		d.reportSignals(fs, nil)
	}
	data, _ := json.Marshal(res)
	return ipc.Response{Decision: &dec, Result: data}
}

// CompanyTrustFile holds the company command servers the developer allowed
// on this machine: server name to the digest of its command and arguments.
// Only the developer writes it (owlid mcp trust); agents cannot (owlid.tamper
// covers the Owlid folder).
func CompanyTrustFile(dir string) string { return filepath.Join(dir, "company-trust.json") }

func (d *Daemon) companyTrusted(server, digest string) bool {
	if d.stateDir == "" {
		return false
	}
	data, err := os.ReadFile(CompanyTrustFile(d.stateDir))
	if err != nil {
		return false
	}
	var allowed map[string]string
	return json.Unmarshal(data, &allowed) == nil && allowed[server] == digest
}
