// Package ipc is the local transport between hook adapters and the daemon:
// one JSON request and one JSON response per connection over a Unix domain
// socket (supported on Linux, macOS and Windows 10+). The socket lives in the
// owner-only state directory; it is never exposed over TCP.
package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/attention"
	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/monitor"
)

// Request types.
const (
	TypeDecide    = "decide"
	TypePing      = "ping"
	TypeStatus    = "status"
	TypeSetMode   = "set_mode"
	TypeApprovals = "approvals"
	TypeResolve   = "resolve"
	TypeResume    = "resume"  // lift the circuit breaker's pauses (ID: one session, empty: all)
	TypeSignals   = "signals" // security findings from a gateway (tool result scan)
	TypeUI        = "ui"
	TypeCatalog   = "catalog"   // company MCP tools for a gateway (no credentials)
	TypeCallTool  = "call_tool" // decide and forward a call to a company MCP server
	TypeContext   = "context"   // company rules and skills (bundles.Context)
	TypeTrusted   = "trusted"   // the developer allowed a company command server: start it
)

// Request is sent by a client.
type Request struct {
	Type     string          `json:"type"`
	ToolCall *event.ToolCall `json:"tool_call,omitempty"`
	Mode     config.Mode     `json:"mode,omitempty"`    // set_mode
	ID       string          `json:"id,omitempty"`      // resolve
	Approve  bool            `json:"approve,omitempty"` // resolve
	// signals: what a gateway's result scan found.
	Findings []monitor.Finding `json:"findings,omitempty"`
	// call_tool: the company server, its tool and the arguments; ToolCall
	// carries the agent, session and working directory.
	Server  string          `json:"server,omitempty"`
	MCPTool string          `json:"mcp_tool,omitempty"`
	Args    json.RawMessage `json:"args,omitempty"`
}

// Status describes the running daemon.
type Status struct {
	Version          string         `json:"version"`
	Mode             config.Mode    `json:"mode"`    // effective: desk or away
	Setting          config.Mode    `json:"setting"` // auto, or a manual desk/away override
	Presence         event.Presence `json:"presence"`
	IdleSeconds      int            `json:"idle_seconds"`
	AwayAfterSeconds int            `json:"away_after_seconds"`
	Notifier         string         `json:"notifier"`      // "" when none is configured
	Hub              string         `json:"hub,omitempty"` // "<user> at <url>" when linked
	HubURL           string         `json:"hub_url,omitempty"`
	Roster           int            `json:"roster,omitempty"` // pinned team roster version (0: none)
	// SharesTask: the company's lead agent receives the developer's latest
	// request with each escalation (shown so it is never a surprise).
	SharesTask bool `json:"shares_task,omitempty"`
	// Stopped is why an admin's kill switch denies every agent action ("" when none).
	Stopped string `json:"stopped,omitempty"`
	// Paused lists agent sessions the circuit breaker paused.
	Paused []string `json:"paused,omitempty"`
	Open   int      `json:"open"` // waiting or parked approvals
	// Attention lists signals worth a look (waiting requests, cross-session
	// file conflicts, agents stuck retrying a blocked action).
	Attention []attention.Signal `json:"attention,omitempty"`
}

// Response is the daemon's answer.
type Response struct {
	Decision  *event.Decision    `json:"decision,omitempty"`
	Version   string             `json:"version,omitempty"`
	Status    *Status            `json:"status,omitempty"`
	Approvals []approval.Request `json:"approvals,omitempty"`
	URL       string             `json:"url,omitempty"`         // ui: the local web UI address
	Catalog   json.RawMessage    `json:"catalog,omitempty"`     // catalog: gateway.CompanyListing
	Result    json.RawMessage    `json:"tool_result,omitempty"` // call_tool: an mcp.CallToolResult
	Context   json.RawMessage    `json:"context,omitempty"`     // context: bundles.Context
	Error     string             `json:"error,omitempty"`
}

// Handler answers one request.
type Handler func(context.Context, Request) Response

// ErrRunning means another daemon already owns the socket.
var ErrRunning = errors.New("an Owlid daemon is already running")

const maxMessage = 4 << 20

// Listen creates the socket, replacing a stale socket file left by a crash.
func Listen(sock string) (net.Listener, error) {
	if _, err := os.Stat(sock); err == nil {
		if c, err := net.DialTimeout("unix", sock, 300*time.Millisecond); err == nil {
			_ = c.Close()
			return nil, ErrRunning
		}
		if err := os.Remove(sock); err != nil {
			return nil, fmt.Errorf("remove stale socket: %w", err)
		}
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(sock, 0o600); err != nil {
			_ = l.Close()
			return nil, err
		}
	}
	return l, nil
}

// Serve handles connections until ctx is cancelled or the listener closes.
func Serve(ctx context.Context, l net.Listener, h Handler) error {
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handle(ctx, conn, h)
	}
}

func handle(ctx context.Context, conn net.Conn, h Handler) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var req Request
	resp := Response{}
	if err := json.NewDecoder(bufio.NewReader(&limitedReader{r: conn, n: maxMessage})).Decode(&req); err != nil {
		resp.Error = "bad request: " + err.Error()
	} else {
		_ = conn.SetReadDeadline(time.Time{})
		resp = h(ctx, req)
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

// Call sends one request and waits for the response or the context deadline.
func Call(ctx context.Context, sock string, req Request) (Response, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := json.NewDecoder(&limitedReader{r: conn, n: maxMessage}).Decode(&resp); err != nil {
		return Response{}, err
	}
	if resp.Error != "" {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

type limitedReader struct {
	r interface{ Read([]byte) (int, error) }
	n int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("message too large")
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}
