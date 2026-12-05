package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/version"
)

// Company servers come from the hub catalog and run inside the daemon: the
// daemon holds their connections and credentials in memory and never hands
// them out. Agents' gateways list their tools and forward calls to the
// daemon, which decides each call with policy before forwarding it.

// CompanyServer is the device's view of one catalog server (the JSON of
// the hub's /device/v1/catalog).
type CompanyServer struct {
	Name            string            `json:"name"`
	Title           string            `json:"title"`
	URL             string            `json:"url,omitempty"`
	Command         string            `json:"command,omitempty"`
	Args            []string          `json:"args,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Leased          bool              `json:"leased,omitempty"` // borrow the credential from the hub for each use
	Allow           []string          `json:"allow"`
	Tools           []ApprovedTool    `json:"tools"`
	NeedsCredential bool              `json:"needs_credential,omitempty"`
}

// ApprovedTool is a definition the company approved.
type ApprovedTool struct {
	Name string `json:"name"`
	Hash string `json:"hash"`
}

// CompanyCatalog is the hub's catalog for this device's owner.
type CompanyCatalog struct {
	Version int             `json:"version"`
	Servers []CompanyServer `json:"servers"`
}

// CompanyListing is what agents' gateways get: no credentials.
type CompanyListing struct {
	Version int                 `json:"version"`
	Servers []CompanyServerView `json:"servers"`
}

// CompanyServerView is one server as gateways see it.
type CompanyServerView struct {
	Name            string            `json:"name"`
	Title           string            `json:"title"`
	Tools           []*mcp.Tool       `json:"tools"`
	Held            map[string]string `json:"held,omitempty"`
	NeedsCredential bool              `json:"needs_credential,omitempty"`
	Error           string            `json:"error,omitempty"`
	// Pending is a command the developer has not allowed yet.
	Pending *PendingCommand `json:"pending,omitempty"`
}

// PendingCommand is a company server's program, waiting for the developer.
type PendingCommand struct {
	Command string   `json:"command"`
	Args    []string `json:"args,omitempty"`
	Digest  string   `json:"digest"`
}

// CommandDigest identifies a command server's program and arguments.
func CommandDigest(command string, args []string) string {
	h := sha256.Sum256([]byte(command + "\x00" + strings.Join(args, "\x00")))
	return hex.EncodeToString(h[:])
}

// trusted reports whether up may start; a command server waiting for the
// developer records why.
func (c *Company) trusted(up *companyUp) bool {
	if up.def.Command == "" {
		return true
	}
	d := CommandDigest(up.def.Command, up.def.Args)
	if c.Trusted != nil && c.Trusted(up.def.Name, d) {
		return true
	}
	up.mu.Lock()
	up.pending = &PendingCommand{Command: up.def.Command, Args: up.def.Args, Digest: d}
	up.err = "this company server runs a program on your machine; review it and allow it with: owlid mcp trust " + up.def.Name
	up.mu.Unlock()
	return false
}

// Retry starts command servers the developer has since allowed.
func (c *Company) Retry(ctx context.Context) {
	c.mu.Lock()
	var waiting []*companyUp
	for _, up := range c.ups {
		up.mu.Lock()
		if up.pending != nil && up.session == nil {
			waiting = append(waiting, up)
		}
		up.mu.Unlock()
	}
	c.mu.Unlock()
	for _, up := range waiting {
		if !c.trusted(up) {
			continue
		}
		up.mu.Lock()
		up.pending, up.err = nil, ""
		up.mu.Unlock()
		if err := c.connect(ctx, up); err != nil {
			up.mu.Lock()
			up.err = err.Error()
			up.mu.Unlock()
		}
	}
}

// Company keeps the company servers connected.
type Company struct {
	Log  *slog.Logger
	Pins *PinStore // first-use pins for command servers the hub could not list
	// Lease borrows a leased server's credential from the hub for the
	// agent session that needs it (leases.go).
	Lease func(ctx context.Context, server, session string) (map[string]string, time.Time, error)
	// Trusted says whether the developer allowed this command (by digest)
	// to run on this machine (owlid mcp trust). Company servers that run a
	// program never start without it: the hub must not be able to run
	// code on every machine.
	Trusted func(server, digest string) bool

	mu      sync.Mutex
	version int
	ups     map[string]*companyUp
}

type companyUp struct {
	def     CompanyServer
	session *mcp.ClientSession
	mu      sync.Mutex
	tools   []*mcp.Tool
	held    map[string]string
	err     string
	lease   lease
	pending *PendingCommand
}

func (c *Company) log() *slog.Logger {
	if c.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return c.Log
}

// Apply makes the running servers match the catalog: new ones connect,
// changed ones reconnect, removed ones close.
func (c *Company) Apply(ctx context.Context, cat CompanyCatalog) {
	c.mu.Lock()
	if c.ups == nil {
		c.ups = map[string]*companyUp{}
	}
	want := map[string]CompanyServer{}
	for _, s := range cat.Servers {
		want[s.Name] = s
	}
	var start []*companyUp
	for name, up := range c.ups {
		if s, ok := want[name]; !ok || !reflect.DeepEqual(s, up.def) {
			if up.session != nil {
				_ = up.session.Close()
			}
			delete(c.ups, name)
		}
	}
	for name, s := range want {
		if _, ok := c.ups[name]; !ok {
			up := &companyUp{def: s, held: map[string]string{}}
			c.ups[name] = up
			start = append(start, up)
		}
	}
	c.version = cat.Version
	c.mu.Unlock()
	for _, up := range start {
		if up.def.NeedsCredential || !c.trusted(up) {
			continue
		}
		if err := c.connect(ctx, up); err != nil {
			up.mu.Lock()
			up.err = err.Error()
			up.mu.Unlock()
			c.log().Warn("company mcp server unavailable", "server", up.def.Name, "err", err)
		}
	}
}

func (c *Company) connect(ctx context.Context, up *companyUp) error {
	var t mcp.Transport
	if up.def.Leased && up.def.URL != "" {
		t = &mcp.StreamableClientTransport{Endpoint: up.def.URL,
			HTTPClient: &http.Client{Transport: leaseTransport{c: c, up: up, next: http.DefaultTransport}}}
	} else {
		var err error
		if t, err = (Server{Command: up.def.Command, Args: up.def.Args, URL: up.def.URL, Headers: up.def.Headers, Literal: true}).Transport(); err != nil {
			return err
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "owlid-daemon", Version: version.Version}, &mcp.ClientOptions{
		ToolListChangedHandler: func(ctx context.Context, _ *mcp.ToolListChangedRequest) {
			if err := c.refresh(context.WithoutCancel(ctx), up); err != nil {
				c.log().Warn("company mcp refresh failed", "server", up.def.Name, "err", err)
			}
		},
	})
	cs, err := client.Connect(cctx, t, nil)
	if err != nil {
		return err
	}
	up.mu.Lock()
	up.session = cs
	up.mu.Unlock()
	return c.refresh(cctx, up)
}

// refresh lists the server's tools and keeps those the owner may use whose
// definition the company approved (or, for unlisted command servers, that
// match their first-use pin).
func (c *Company) refresh(ctx context.Context, up *companyUp) error {
	var listed []*mcp.Tool
	for t, err := range up.session.Tools(ctx, nil) {
		if err != nil {
			return err
		}
		listed = append(listed, t)
	}
	approved := map[string]string{}
	for _, t := range up.def.Tools {
		approved[t.Name] = t.Hash
	}
	var pinned map[string]bool
	held := map[string]string{}
	if len(approved) == 0 && c.Pins != nil {
		var err error
		pinned, held, err = (&Gateway{opts: Options{Pins: c.Pins}}).checkPins("company:"+up.def.Name, listed)
		if err != nil {
			return err
		}
	}
	var tools []*mcp.Tool
	for _, t := range listed {
		if !allowed(up.def.Allow, t.Name) {
			continue
		}
		switch {
		case len(approved) == 0 && (c.Pins == nil || pinned[t.Name]):
		case len(approved) == 0:
			continue // held by the first-use pins (reason recorded)
		case approved[t.Name] == "":
			held[t.Name] = "the company has not approved this tool"
			continue
		case approved[t.Name] != ToolHash(t):
			held[t.Name] = "its definition differs from the one the company approved"
			continue
		}
		if s, err := objectSchema(t.InputSchema); err == nil {
			t.InputSchema = s
			tools = append(tools, t)
		}
	}
	up.mu.Lock()
	up.tools, up.held, up.err = tools, held, ""
	up.mu.Unlock()
	for name, why := range held {
		c.log().Warn("company mcp tool held", "server", up.def.Name, "tool", name, "reason", why)
	}
	return nil
}

func allowed(globs []string, tool string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, tool); ok {
			return true
		}
	}
	return false
}

// List is the company tools for agents' gateways.
func (c *Company) List() CompanyListing {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := CompanyListing{Version: c.version, Servers: []CompanyServerView{}}
	for _, up := range c.ups {
		up.mu.Lock()
		out.Servers = append(out.Servers, CompanyServerView{Name: up.def.Name, Title: up.def.Title, Tools: up.tools,
			Held: up.held, NeedsCredential: up.def.NeedsCredential, Error: up.err, Pending: up.pending})
		up.mu.Unlock()
	}
	sort.Slice(out.Servers, func(i, j int) bool { return out.Servers[i].Name < out.Servers[j].Name })
	return out
}

// Call forwards an already-decided call to a company server.
func (c *Company) Call(ctx context.Context, server, tool string, args json.RawMessage) (*mcp.CallToolResult, error) {
	c.mu.Lock()
	up := c.ups[server]
	c.mu.Unlock()
	if up == nil {
		return nil, fmt.Errorf("no company server %q", server)
	}
	up.mu.Lock()
	cs, ok := up.session, false
	for _, t := range up.tools {
		ok = ok || t.Name == tool
	}
	up.mu.Unlock()
	if cs == nil || !ok {
		return nil, fmt.Errorf("%s has no tool %q available to you", server, tool)
	}
	var a any
	if len(args) > 0 {
		a = args
	}
	return cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: a})
}

// Close stops every company server.
func (c *Company) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, up := range c.ups {
		if up.session != nil {
			_ = up.session.Close()
		}
	}
	c.ups = nil
}
