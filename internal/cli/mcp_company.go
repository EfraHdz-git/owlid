package cli

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/bundles"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/ipc"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

// daemonCompany is the gateway's company source: the daemon, which holds
// the company servers and their credentials.
type daemonCompany struct{ timeout int }

func (daemonCompany) call(ctx context.Context, req ipc.Request, budget time.Duration) (ipc.Response, error) {
	dir, err := supervisedDir()
	if err != nil {
		return ipc.Response{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return ipc.Call(ctx, paths.Socket(dir), req)
}

func (d daemonCompany) Listing(ctx context.Context) (*gateway.CompanyListing, error) {
	resp, err := d.call(ctx, ipc.Request{Type: ipc.TypeCatalog}, 10*time.Second)
	if err != nil {
		return nil, err
	}
	var l gateway.CompanyListing
	if err := json.Unmarshal(resp.Catalog, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

// Knowledge returns the company's rules and skills.
func (d daemonCompany) Knowledge(ctx context.Context) (*bundles.Context, error) {
	resp, err := d.call(ctx, ipc.Request{Type: ipc.TypeContext}, 10*time.Second)
	if err != nil {
		return nil, err
	}
	var bc bundles.Context
	if err := json.Unmarshal(resp.Context, &bc); err != nil {
		return nil, err
	}
	return &bc, nil
}

func (d daemonCompany) Call(ctx context.Context, tc *event.ToolCall, server, tool string, args json.RawMessage) (*event.Decision, *mcp.CallToolResult, error) {
	budget := max(time.Duration(d.timeout)*time.Second-5*time.Second, time.Second)
	resp, err := d.call(ctx, ipc.Request{Type: ipc.TypeCallTool, ToolCall: tc, Server: server, MCPTool: tool, Args: args}, budget)
	if err != nil {
		return nil, nil, errors.New("the Owlid daemon is not running, so company tools are unavailable")
	}
	if resp.Error != "" && resp.Decision == nil {
		return nil, nil, errors.New(resp.Error)
	}
	if resp.Decision != nil && resp.Decision.Outcome != event.OutcomeAllow {
		return resp.Decision, nil, nil
	}
	if resp.Error != "" {
		return resp.Decision, nil, errors.New(resp.Error)
	}
	var res mcp.CallToolResult
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		return resp.Decision, nil, err
	}
	return resp.Decision, &res, nil
}
