package hubclient

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/EfraHdz-git/owlid/internal/agents"
	"github.com/EfraHdz-git/owlid/internal/hub"
)

// agentSyncEvery is how often a gateway reports its agents and picks up
// suspensions: a person removed from the team loses their agents within it.
var agentSyncEvery = time.Minute

// SyncAgents reports this gateway's agents (no keys) and returns the ones
// the hub suspended.
func (c *Client) SyncAgents(ctx context.Context, list []hub.DeviceAgent) (*hub.AgentSync, error) {
	var out hub.AgentSync
	if err := c.call(ctx, c.http, http.MethodPost, "/device/v1/agents", hub.AgentReport{Agents: list}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AgentReport is what the gateway tells the hub about its registry.
func AgentReport(reg *agents.Registry) ([]hub.DeviceAgent, error) {
	list, err := reg.List()
	if err != nil {
		return nil, err
	}
	out := make([]hub.DeviceAgent, 0, len(list))
	for _, a := range list {
		out = append(out, hub.DeviceAgent{ID: a.ID, Owner: a.Owner, Process: a.Process, Description: a.Description,
			KeyHint: a.KeyHint, Disabled: a.Disabled, Created: a.Created, LastUsed: reg.LastUsed(a.ID), Tools: a.Tools})
	}
	return out, nil
}

// WatchAgents keeps the hub's view of this gateway's agents current and
// applies its suspensions. A gateway revoked from the hub suspends every
// agent (fail closed); an unreachable hub leaves the last suspensions in
// place.
func (c *Client) WatchAgents(ctx context.Context, log *slog.Logger, reg *agents.Registry) {
	for {
		c.syncAgentsOnce(ctx, log, reg)
		select {
		case <-ctx.Done():
			return
		case <-time.After(agentSyncEvery):
		}
	}
}

func (c *Client) syncAgentsOnce(ctx context.Context, log *slog.Logger, reg *agents.Registry) {
	list, err := AgentReport(reg)
	if err != nil {
		log.Warn("agent registry unreadable; not reported to the hub", "err", err)
		return
	}
	res, err := c.SyncAgents(ctx, list)
	switch {
	case errors.Is(err, ErrRevoked):
		if err := reg.SetHubSuspensions(nil, "this gateway was revoked from the hub"); err != nil {
			log.Error("could not suspend agents after the gateway was revoked", "err", err)
		}
		return
	case err != nil:
		log.Warn("agents not synced with the hub; keeping the last suspensions", "err", err)
		return
	}
	sus := map[string]string{}
	for _, s := range res.Suspended {
		sus[s.ID] = s.Reason
	}
	before := map[string]bool{}
	for _, a := range list {
		if reg.HubSuspension(a.ID) != "" {
			before[a.ID] = true
		}
	}
	if err := reg.SetHubSuspensions(sus, ""); err != nil {
		log.Error("hub suspensions not saved", "err", err)
		return
	}
	for id, why := range sus {
		if !before[id] {
			log.Warn("agent suspended by the hub", "agent", id, "reason", why)
		}
	}
}
