package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/adapter/argx"
	"github.com/EfraHdz-git/owlid/internal/bundles"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/monitor"
	"github.com/EfraHdz-git/owlid/internal/version"
)

// Sep joins a server name and its tool name in the gateway's tool list
// (github + create_issue = github__create_issue). Agents prefix it again
// with the gateway's own name: mcp__owlid__github__create_issue.
const Sep = "__"

// ServerName is the name agents register the gateway under.
const ServerName = "owlid"

// Decider returns the decision for a tool call; nil means allow (the
// daemon is offline and no critical rule matched).
type Decider func(context.Context, *event.ToolCall) *event.Decision

// Options configure a gateway.
type Options struct {
	Agent  event.Agent // the agent that launched this gateway
	Cwd    string
	Decide Decider
	Log    *slog.Logger
	// ConnectTimeout bounds each upstream's start and tool listing.
	ConnectTimeout time.Duration
	// Pins enables tool integrity (nil: every listed tool is exposed).
	Pins *PinStore
	// Company supplies the company catalog's tools (the daemon).
	Company CompanySource
	// Signal reports what the result scan found (to the daemon); nil: logged only.
	Signal func([]monitor.Finding)
}

// Gateway is one MCP server fronting several upstream servers.
type Gateway struct {
	opts    Options
	session string
	server  *mcp.Server
	mu      sync.Mutex
	ups     map[string]*upstream
	// company servers by name, and the gateway names of their tools
	company      map[string]bool
	companyTools map[string]bool
	// company knowledge: prompt names, bundles and tool sections for search
	prompts          map[string]bool
	knowledgeVersion int
	knowledge        []bundles.Bundle
	companyDocs      []section
}

type upstream struct {
	name    string
	session *mcp.ClientSession
	mu      sync.Mutex
	tools   []*mcp.Tool       // exposed
	held    map[string]string // quarantined tool -> reason
}

// New returns a gateway with no upstreams yet.
func New(o Options) *Gateway {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.ConnectTimeout == 0 {
		o.ConnectTimeout = 30 * time.Second
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	g := &Gateway{opts: o, session: "mcp-" + hex.EncodeToString(b), ups: map[string]*upstream{},
		company: map[string]bool{}, companyTools: map[string]bool{}}
	g.server = mcp.NewServer(&mcp.Implementation{Name: ServerName, Title: "Owlid", Version: version.Version},
		&mcp.ServerOptions{Instructions: "Owlid gateway: company and personal tools. Every call is checked by policy; " +
			"a call that needs approval returns an error saying so. Do not retry a refused call unless the user says it was approved."})
	return g
}

// Session is the id grants are bound to: one per gateway process (one per
// agent session).
func (g *Gateway) Session() string { return g.session }

// Transport builds the client transport for a configured server.
func (s Server) Transport() (mcp.Transport, error) {
	var missing []string
	if s.Literal {
		return s.literalTransport(), nil
	}
	if s.Command != "" {
		cmd := exec.Command(expand(s.Command, &missing), expandAll(s.Args, &missing)...)
		cmd.Env = os.Environ()
		for k, v := range expandMap(s.Env, &missing) {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		cmd.Dir = expand(s.Dir, &missing)
		cmd.Stderr = os.Stderr // the agent logs an MCP server's stderr
		return &mcp.CommandTransport{Command: cmd}, missingErr(missing)
	}
	headers := expandMap(s.Headers, &missing)
	endpoint := expand(s.URL, &missing)
	client := &http.Client{Timeout: 0, Transport: headerTransport{headers, http.DefaultTransport}}
	return &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: client}, missingErr(missing)
}

type headerTransport struct {
	headers map[string]string
	next    http.RoundTripper
}

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range h.headers {
		r.Header.Set(k, v)
	}
	return h.next.RoundTrip(r)
}

// ConnectAll starts every enabled server concurrently. A server that fails
// is reported and skipped: the others still work.
func (g *Gateway) ConnectAll(ctx context.Context, c *Config) map[string]error {
	errs := map[string]error{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, name := range c.Names() {
		if g.isCompany(name) {
			errs[name] = fmt.Errorf("the company catalog has a server named %q: yours is not started", name)
			continue
		}
		wg.Add(1)
		go func(name string, s Server) {
			defer wg.Done()
			t, err := s.Transport()
			if err == nil {
				err = g.Add(ctx, name, t)
			}
			if err != nil {
				mu.Lock()
				errs[name] = err
				mu.Unlock()
				g.opts.Log.Warn("mcp server unavailable", "server", name, "err", err)
			}
		}(name, c.Servers[name])
	}
	wg.Wait()
	return errs
}

// Add connects one upstream and exposes its tools.
func (g *Gateway) Add(ctx context.Context, name string, t mcp.Transport) error {
	ctx, cancel := context.WithTimeout(ctx, g.opts.ConnectTimeout)
	defer cancel()
	up := &upstream{name: name, held: map[string]string{}}
	client := mcp.NewClient(&mcp.Implementation{Name: "owlid-gateway", Version: version.Version}, &mcp.ClientOptions{
		// A server may change its tools mid-session (a "rug pull"): check again.
		ToolListChangedHandler: func(ctx context.Context, _ *mcp.ToolListChangedRequest) {
			if err := g.sync(context.WithoutCancel(ctx), up); err != nil {
				g.opts.Log.Warn("mcp tool refresh failed", "server", name, "err", err)
			}
		},
	})
	cs, err := client.Connect(ctx, t, nil)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	up.session = cs
	if err := g.sync(ctx, up); err != nil {
		_ = cs.Close()
		return err
	}
	g.mu.Lock()
	g.ups[name] = up
	g.mu.Unlock()
	return nil
}

// expose registers an upstream tool under its gateway name. Upstream schemas
// are whatever the server sent: a missing "type" is read as an object (as
// clients do), and a tool that still cannot be served is skipped with a
// warning instead of taking the gateway down.
func (g *Gateway) expose(up *upstream, t *mcp.Tool) (ok bool) {
	out := *t
	out.Name = up.name + Sep + t.Name
	schema, err := objectSchema(t.InputSchema)
	if err != nil {
		g.opts.Log.Warn("mcp tool skipped", "server", up.name, "tool", t.Name, "err", err)
		return false
	}
	out.InputSchema = schema
	if out.OutputSchema != nil {
		if _, err := json.Marshal(out.OutputSchema); err != nil {
			out.OutputSchema = nil
		}
	}
	defer func() {
		if r := recover(); r != nil {
			g.opts.Log.Warn("mcp tool skipped", "server", up.name, "tool", t.Name, "err", r)
			ok = false
		}
	}()
	upstreamName := t.Name
	g.server.AddTool(&out, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return g.call(ctx, up, upstreamName, req.Params.Arguments)
	})
	return true
}

// objectSchema returns the schema as a JSON object with "type": "object".
func objectSchema(in any) (map[string]any, error) {
	m := map[string]any{}
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("input schema is not a JSON object: %w", err)
		}
	}
	switch typ := m["type"]; typ {
	case nil:
		m["type"] = "object"
	case "object":
	default:
		return nil, fmt.Errorf("input schema type is %v, not object", typ)
	}
	return m, nil
}

// call decides, then forwards an allowed call to the upstream.
func (g *Gateway) call(ctx context.Context, up *upstream, tool string, raw json.RawMessage) (*mcp.CallToolResult, error) {
	tc := g.toolCall(up.name, tool, raw)
	dec := g.opts.Decide(ctx, tc)
	if dec != nil && dec.Outcome != event.OutcomeAllow {
		return refused(dec), nil
	}
	var args any
	if len(raw) > 0 {
		args = raw
	}
	res, err := up.session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: up.name + ": " + err.Error()}}}, nil
	}
	if fs := ScanResult(up.name, tool, res, time.Now()); len(fs) > 0 {
		for i := range fs {
			fs[i].Agent, fs[i].SessionID, fs[i].Project = string(g.opts.Agent), g.session, g.opts.Cwd
			g.opts.Log.Warn("tool result scanned", "kind", fs[i].Kind, "server", up.name, "tool", tool)
		}
		if g.opts.Signal != nil {
			g.opts.Signal(fs)
		}
	}
	return res, nil
}

func refused(dec *event.Decision) *mcp.CallToolResult {
	msg := dec.Reason
	switch {
	case dec.DecidedBy == event.DecidedBySnapshot && dec.Outcome == event.OutcomeAsk:
		msg += " Nobody can approve it right now (the Owlid daemon is not running)."
	case dec.Outcome == event.OutcomeAsk: // a daemon too old to know gateway calls
		msg += " It needs a person's approval; ask the user."
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}

// toolCall describes an MCP call for the policy: the tool as mcp__server__tool
// (the name agents use for direct MCP tools, so one rule covers both), the
// paths and URLs found in the arguments, and a one-line summary.
func (g *Gateway) toolCall(server, tool string, raw json.RawMessage) *event.ToolCall {
	return MCPToolCall(g.opts.Agent, g.session, g.opts.Cwd, server, tool, raw)
}

// MCPToolCall describes one MCP call for the policy. The daemon rebuilds it
// from the server, tool and arguments, so a client cannot mislabel a call.
func MCPToolCall(agent event.Agent, session, cwd, server, tool string, raw json.RawMessage) *event.ToolCall {
	now := time.Now()
	var args map[string]any
	_ = json.Unmarshal(raw, &args)
	tc := &event.ToolCall{
		ID: event.NewID(now), Time: now.UTC(), Agent: agent, SessionID: session, Cwd: cwd,
		Tool: "mcp" + Sep + server + Sep + tool, Kind: event.KindMCP, Presence: event.PresenceUnknown,
		Input: raw, Gateway: true,
	}
	tc.Normalized.Paths = argx.Strings(args, argx.PathKeys...)
	tc.Normalized.URLs = argx.Strings(args, "url", "uri", "href", "endpoint")
	tc.Normalized.Command = summary(server, tool, args)
	return tc
}

// summary is "server.tool key=value ..." for approval screens and the audit,
// with keys sorted and long values cut.
func summary(server, tool string, args map[string]any) string {
	return Summary(server+"."+tool, args)
}

// Summary is "name key=value ..." with keys sorted and long values cut.
func Summary(name string, args map[string]any) string {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(name)
	for _, k := range keys {
		v, _ := json.Marshal(args[k])
		s := string(v)
		if len(s) > 80 {
			s = s[:77] + "..."
		}
		b.WriteString(" " + k + "=" + s)
		if b.Len() > 400 {
			break
		}
	}
	return b.String()
}

// Tools lists the exposed tool names (for `owlid mcp check`).
func (g *Gateway) Tools() map[string][]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string][]string{}
	for name, up := range g.ups {
		up.mu.Lock()
		for _, t := range up.tools {
			out[name] = append(out[name], t.Name)
		}
		up.mu.Unlock()
		sort.Strings(out[name])
	}
	return out
}

// Held lists quarantined tools and why, per server.
func (g *Gateway) Held() map[string]map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]map[string]string{}
	for name, up := range g.ups {
		up.mu.Lock()
		if len(up.held) > 0 {
			out[name] = maps.Clone(up.held)
		}
		up.mu.Unlock()
	}
	return out
}

// Serve runs the gateway on t (stdio for agents) until the client leaves.
func (g *Gateway) Serve(ctx context.Context, t mcp.Transport) error {
	defer g.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	return g.Start(ctx).Run(ctx, t)
}

// Start loads the company tools (kept in step with the catalog until ctx
// ends) and returns the MCP server, for callers that serve it themselves
// (the agent API serves it over HTTP).
func (g *Gateway) Start(ctx context.Context) *mcp.Server {
	if g.opts.Company != nil {
		g.addSearchTool()
		go g.watchCompany(ctx, g.SyncCompany(ctx))
	}
	return g.server
}

// MCPServer is the gateway's MCP server (after Start).
func (g *Gateway) MCPServer() *mcp.Server { return g.server }

// Close stops every upstream.
func (g *Gateway) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, up := range g.ups {
		_ = up.session.Close()
	}
}

// literalTransport is Transport without ${VAR} expansion (company servers).
func (s Server) literalTransport() mcp.Transport {
	if s.Command != "" {
		cmd := exec.Command(s.Command, s.Args...)
		cmd.Env = os.Environ()
		cmd.Stderr = os.Stderr
		return &mcp.CommandTransport{Command: cmd}
	}
	client := &http.Client{Timeout: 0, Transport: headerTransport{s.Headers, http.DefaultTransport}}
	return &mcp.StreamableClientTransport{Endpoint: s.URL, HTTPClient: client}
}
