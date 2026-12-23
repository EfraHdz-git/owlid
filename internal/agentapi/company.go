package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/gateway"
)

// companySource gives an agent's gateway the company tools straight from
// the daemon (no IPC: the API runs inside it). Every call is rebuilt here
// from server, tool and arguments, stamped with the agent's identity as the
// registry has it now, and decided by the daemon before it is forwarded.
type companySource struct {
	s  *Server
	id string
}

// ToolGrantRule names refusals of company tools an agent was not granted.
const ToolGrantRule = "agent.tool_grant"

// Listing is the company catalog cut down to the tools the agent was
// granted (none by default). The version changes when the grants do, so an
// open session picks up a new grant.
func (c *companySource) Listing(context.Context) (*gateway.CompanyListing, error) {
	l := c.s.backend.Company().List()
	a, err := c.s.registry.Get(c.id)
	if err != nil {
		return &gateway.CompanyListing{Version: -1, Servers: []gateway.CompanyServerView{}}, nil
	}
	out := gateway.CompanyListing{Version: grantVersion(l.Version, a.Tools), Servers: []gateway.CompanyServerView{}}
	for _, srv := range l.Servers {
		view := srv
		view.Tools = nil
		for _, t := range srv.Tools {
			if a.AllowsTool(srv.Name, t.Name) {
				view.Tools = append(view.Tools, t)
			}
		}
		if len(view.Tools) > 0 {
			out.Servers = append(out.Servers, view)
		}
	}
	return &out, nil
}

// grantVersion folds the grants into the catalog version.
func grantVersion(v int, grants []string) int {
	h := crc32.ChecksumIEEE([]byte(strings.Join(grants, "\n")))
	return v*1_000_003 + int(h%1_000_003)
}

func (c *companySource) Call(ctx context.Context, _ *event.ToolCall, server, tool string, args json.RawMessage) (*event.Decision, *mcp.CallToolResult, error) {
	a, err := c.s.registry.Get(c.id)
	if err != nil || a.Disabled {
		return nil, nil, errors.New("this agent is no longer registered or is disabled")
	}
	tc := gateway.MCPToolCall(event.AgentService, "", "", server, tool, args)
	h := gateway.RequestHeader(ctx)
	c.s.stamp(tc, a, h.Get(HeaderRunID), h.Get(HeaderOnBehalfOf), strings.Split(h.Get(HeaderVia), ","))
	if !a.AllowsTool(server, tool) {
		dec := c.s.backend.Refuse(ctx, tc, ToolGrantRule, fmt.Sprintf("Owlid: %s was not granted the company tool %s__%s. "+
			"A person on the gateway grants tools with: owlid agents tools %s <globs>", a.ID, server, tool, a.ID))
		return &dec, nil, nil
	}
	dec, res, err := c.s.backend.CallCompany(ctx, tc, server, tool, args)
	if dec.Outcome == event.OutcomePark {
		c.s.own(tc.ID, a.ID)
		dec.Reason += " Do not retry yet; once it is approved, call the same tool with the same arguments and the same " + HeaderRunID + "."
	}
	return &dec, res, err
}
