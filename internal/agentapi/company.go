package agentapi

import (
	"context"
	"encoding/json"
	"errors"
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

func (c *companySource) Listing(context.Context) (*gateway.CompanyListing, error) {
	l := c.s.backend.Company().List()
	return &l, nil
}

func (c *companySource) Call(ctx context.Context, _ *event.ToolCall, server, tool string, args json.RawMessage) (*event.Decision, *mcp.CallToolResult, error) {
	a, err := c.s.registry.Get(c.id)
	if err != nil || a.Disabled {
		return nil, nil, errors.New("this agent is no longer registered or is disabled")
	}
	tc := gateway.MCPToolCall(event.AgentService, "", "", server, tool, args)
	h := gateway.RequestHeader(ctx)
	c.s.stamp(tc, a, h.Get(HeaderRunID), h.Get(HeaderOnBehalfOf), strings.Split(h.Get(HeaderVia), ","))
	dec, res, err := c.s.backend.CallCompany(ctx, tc, server, tool, args)
	if dec.Outcome == event.OutcomePark {
		c.s.own(tc.ID, a.ID)
		dec.Reason += " Do not retry yet; once it is approved, call the same tool with the same arguments and the same " + HeaderRunID + "."
	}
	return &dec, res, err
}
