package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/event"
)

// CompanySource gives a gateway the company tools: the daemon, over IPC.
// Call returns the daemon's decision and, when it allowed the call, the
// server's result.
type CompanySource interface {
	Listing(ctx context.Context) (*CompanyListing, error)
	Call(ctx context.Context, tc *event.ToolCall, server, tool string, args json.RawMessage) (*event.Decision, *mcp.CallToolResult, error)
}

type headerKey struct{}

// RequestHeader returns the HTTP header of the MCP request a company tool
// call arrived in (the gateway served over HTTP), or nil.
func RequestHeader(ctx context.Context) http.Header {
	h, _ := ctx.Value(headerKey{}).(http.Header)
	return h
}

// companyPoll is how often a gateway checks the daemon for catalog changes.
var companyPoll = 30 * time.Second

// SyncCompany registers the company tools (and drops ones that went away).
// It reports the listing version, or -1 when the daemon is unreachable.
func (g *Gateway) SyncCompany(ctx context.Context) int {
	src := g.opts.Company
	if src == nil {
		return -1
	}
	l, err := src.Listing(ctx)
	if err != nil {
		g.opts.Log.Warn("company tools unavailable", "err", err)
		return -1
	}
	want := map[string]bool{}
	var docs []section
	g.mu.Lock()
	for _, s := range l.Servers {
		for _, t := range s.Tools {
			docs = append(docs, section{source: s.Title + " (company tool)", heading: s.Name + Sep + t.Name, text: t.Description})
		}
		if s.NeedsCredential {
			g.opts.Log.Warn("company mcp server needs your token (console Tools page)", "server", s.Name)
		}
		for _, t := range s.Tools {
			name := s.Name + Sep + t.Name
			want[name] = true
			server, tool := s.Name, t.Name
			out := *t
			out.Name = name
			g.server.AddTool(&out, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if req.Extra != nil && req.Extra.Header != nil {
					ctx = context.WithValue(ctx, headerKey{}, req.Extra.Header)
				}
				return g.callCompany(ctx, server, tool, req.Params.Arguments)
			})
		}
		g.company[s.Name] = true
	}
	var gone []string
	for name := range g.companyTools {
		if !want[name] {
			gone = append(gone, name)
		}
	}
	g.companyTools, g.companyDocs = want, docs
	g.mu.Unlock()
	if len(gone) > 0 {
		g.server.RemoveTools(gone...)
	}
	g.syncKnowledge(ctx)
	return l.Version
}

func (g *Gateway) callCompany(ctx context.Context, server, tool string, args json.RawMessage) (*mcp.CallToolResult, error) {
	tc := g.toolCall(server, tool, args)
	dec, res, err := g.opts.Company.Call(ctx, tc, server, tool, args)
	switch {
	case dec != nil && dec.Outcome != event.OutcomeAllow:
		return refused(dec), nil
	case err != nil:
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: server + ": " + err.Error()}}}, nil
	}
	return res, nil
}

// watchCompany re-syncs when the catalog version changes, so agents in an
// open session get the company's new tools (tools/list_changed).
func (g *Gateway) watchCompany(ctx context.Context, version int) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(companyPoll):
		}
		l, err := g.opts.Company.Listing(ctx)
		if err == nil && l.Version != version {
			version = g.SyncCompany(ctx)
		} else {
			g.syncKnowledge(ctx)
		}
	}
}

// isCompany reports whether a server name belongs to the company catalog
// (a personal server with the same name is not started).
func (g *Gateway) isCompany(name string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.company[name]
}
