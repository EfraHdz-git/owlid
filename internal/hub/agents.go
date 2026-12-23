package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// The company's registry of autonomous agents (ARCHITECTURE 8.1). Agents
// are registered on the gateway machine that serves them (owlid agents),
// which keeps their keys: the hub never sees one, so a compromised hub
// cannot create an agent that works. Gateways report their agents here;
// the hub gives admins one view of every agent, its owner, process and
// last use, and sends suspensions back. A suspension only ever takes
// access away, and the hub lifts only the ones it imposed.
//
// An agent whose owner is not a person on the team is suspended: no
// orphans. Removing a person suspends their agents on the next sync.

const agentsSchema = `
CREATE TABLE IF NOT EXISTS agents (device_id TEXT NOT NULL, id TEXT NOT NULL, owner TEXT NOT NULL, process TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', key_hint TEXT NOT NULL DEFAULT '', disabled INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL DEFAULT 0,
  last_used INTEGER NOT NULL DEFAULT 0, reported INTEGER NOT NULL, suspended INTEGER NOT NULL DEFAULT 0,
  suspend_reason TEXT NOT NULL DEFAULT '', suspended_by TEXT NOT NULL DEFAULT '', suspended_at INTEGER NOT NULL DEFAULT 0,
  tools TEXT NOT NULL DEFAULT '[]', PRIMARY KEY (device_id, id));
`

// agentsMigrations upgrade hubs created before tool grants were reported.
var agentsMigrations = []string{`ALTER TABLE agents ADD COLUMN tools TEXT NOT NULL DEFAULT '[]'`}

// DeviceAgent is one agent as its gateway reports it (no key).
type DeviceAgent struct {
	ID          string    `json:"id"`
	Owner       string    `json:"owner"`
	Process     string    `json:"process,omitempty"`
	Description string    `json:"description,omitempty"`
	KeyHint     string    `json:"key_hint,omitempty"`
	Disabled    bool      `json:"disabled,omitempty"` // turned off on the gateway itself
	Created     time.Time `json:"created"`
	LastUsed    time.Time `json:"last_used,omitzero"`
	Tools       []string  `json:"tools,omitempty"` // company tools granted on the gateway
}

// AgentReport is the body of POST /device/v1/agents.
type AgentReport struct {
	Agents []DeviceAgent `json:"agents"`
}

// AgentSuspension tells a gateway to refuse an agent's key.
type AgentSuspension struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// AgentSync answers a report: the agents the gateway must refuse now.
type AgentSync struct {
	Suspended []AgentSuspension `json:"suspended"`
}

// RegisteredAgent is one row of the console's Agents page.
type RegisteredAgent struct {
	GatewayID   string    `json:"gateway_id"`
	Gateway     string    `json:"gateway"` // device name
	ID          string    `json:"id"`
	Owner       string    `json:"owner"`
	OwnerKnown  bool      `json:"owner_known"`
	Process     string    `json:"process,omitempty"`
	Description string    `json:"description,omitempty"`
	KeyHint     string    `json:"key_hint,omitempty"`
	Tools       []string  `json:"tools"`
	Created     time.Time `json:"created"`
	LastUsed    time.Time `json:"last_used,omitzero"`
	Reported    time.Time `json:"reported"`
	// Status is active, suspended (by the hub), orphan (owner not on the
	// team) or disabled (on the gateway).
	Status      string    `json:"status"`
	Reason      string    `json:"reason,omitempty"`
	SuspendedBy string    `json:"suspended_by,omitempty"`
	SuspendedAt time.Time `json:"suspended_at,omitzero"`
}

const maxAgentsPerGateway = 500

// ReportAgents replaces a gateway's inventory and returns what it must
// refuse. Suspensions set on the hub survive reports.
func (s *Store) ReportAgents(ctx context.Context, deviceID string, list []DeviceAgent) ([]AgentSuspension, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.now().Unix()
	seen := map[string]bool{}
	for _, a := range list {
		a.ID = trimTo(a.ID, 63)
		if a.ID == "" || seen[a.ID] {
			continue
		}
		seen[a.ID] = true
		var used int64
		if !a.LastUsed.IsZero() {
			used = a.LastUsed.Unix()
		}
		tools := a.Tools
		if len(tools) > 50 {
			tools = tools[:50]
		}
		for i := range tools {
			tools[i] = trimTo(tools[i], 128)
		}
		grants, _ := json.Marshal(append([]string{}, tools...))
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents (device_id,id,owner,process,description,key_hint,disabled,created,last_used,reported,tools)
			VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(device_id,id) DO UPDATE SET owner=excluded.owner, process=excluded.process,
			description=excluded.description, key_hint=excluded.key_hint, disabled=excluded.disabled, created=excluded.created,
			last_used=MAX(agents.last_used, excluded.last_used), reported=excluded.reported, tools=excluded.tools`,
			deviceID, a.ID, trimTo(a.Owner, 64), trimTo(a.Process, 64), trimTo(a.Description, 200),
			trimTo(a.KeyHint, 8), boolInt(a.Disabled), a.Created.Unix(), used, now, string(grants)); err != nil {
			return nil, err
		}
	}
	// Agents the gateway no longer reports leave the registry.
	var gone []string
	rows, err := tx.QueryContext(ctx, `SELECT id FROM agents WHERE device_id=?`, deviceID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && !seen[id] {
			gone = append(gone, id)
		}
	}
	_ = rows.Close()
	for _, id := range gone {
		if _, err := tx.ExecContext(ctx, `DELETE FROM agents WHERE device_id=? AND id=?`, deviceID, id); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	registered, err := s.Agents(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	out := []AgentSuspension{}
	for _, a := range registered {
		if a.Status == "suspended" || a.Status == "orphan" {
			out = append(out, AgentSuspension{ID: a.ID, Reason: a.Reason})
		}
	}
	return out, nil
}

// Agents lists the registry (one gateway, or all when deviceID is empty).
func (s *Store) Agents(ctx context.Context, deviceID string) ([]RegisteredAgent, error) {
	q := `SELECT a.device_id, COALESCE(d.name,''), a.id, a.owner, a.process, a.description, a.key_hint, a.disabled, a.created,
		a.last_used, a.reported, a.suspended, a.suspend_reason, a.suspended_by, a.suspended_at, a.tools
		FROM agents a LEFT JOIN devices d ON d.id=a.device_id`
	var args []any
	if deviceID != "" {
		q += ` WHERE a.device_id=?`
		args = append(args, deviceID)
	}
	// The team first: the store has one connection, which the rows below
	// hold until they are closed.
	people := map[string]bool{}
	us, err := s.Users(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range us {
		people[strings.ToLower(u.Name)] = true
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY a.id, d.name`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []RegisteredAgent{}
	for rows.Next() {
		var a RegisteredAgent
		var disabled, suspended int
		var created, used, reported, suspendedAt int64
		var grants string
		if err := rows.Scan(&a.GatewayID, &a.Gateway, &a.ID, &a.Owner, &a.Process, &a.Description, &a.KeyHint, &disabled, &created,
			&used, &reported, &suspended, &a.Reason, &a.SuspendedBy, &suspendedAt, &grants); err != nil {
			return nil, err
		}
		a.Tools = []string{}
		_ = json.Unmarshal([]byte(grants), &a.Tools)
		a.Created, a.Reported = time.Unix(created, 0).UTC(), time.Unix(reported, 0).UTC()
		if used > 0 {
			a.LastUsed = time.Unix(used, 0).UTC()
		}
		if suspendedAt > 0 {
			a.SuspendedAt = time.Unix(suspendedAt, 0).UTC()
		}
		a.OwnerKnown = people[strings.ToLower(a.Owner)]
		switch {
		case suspended == 1:
			a.Status = "suspended"
		case !a.OwnerKnown:
			a.Status, a.Reason, a.SuspendedBy = "orphan", "its owner "+a.Owner+" is not a person on the team", ""
		case disabled == 1:
			a.Status, a.Reason, a.SuspendedBy = "disabled", "disabled on its gateway", ""
		default:
			a.Status, a.Reason, a.SuspendedBy = "active", "", ""
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SuspendAgent sets or lifts a hub suspension.
func (s *Store) SuspendAgent(ctx context.Context, deviceID, id string, suspend bool, reason, by string) error {
	var res interface{ RowsAffected() (int64, error) }
	var err error
	if suspend {
		res, err = s.db.ExecContext(ctx, `UPDATE agents SET suspended=1, suspend_reason=?, suspended_by=?, suspended_at=? WHERE device_id=? AND id=?`,
			trimTo(reason, 200), by, s.now().Unix(), deviceID, id)
	} else {
		res, err = s.db.ExecContext(ctx, `UPDATE agents SET suspended=0, suspend_reason='', suspended_by='', suspended_at=0 WHERE device_id=? AND id=?`, deviceID, id)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func trimTo(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// deviceAgents takes a gateway's inventory and answers its suspensions.
func (s *Server) deviceAgents(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	var rep AgentReport
	if decodeMax(r, &rep, 512<<10) != nil || len(rep.Agents) > maxAgentsPerGateway {
		fail(w, http.StatusBadRequest, "an agent report is required")
		return
	}
	sus, err := s.store.ReportAgents(r.Context(), d.ID, rep.Agents)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, AgentSync{Suspended: sus})
}

// consoleAgents lists agents: admins see all, others the ones they own.
func (s *Server) consoleAgents(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	all, err := s.store.Agents(r.Context(), "")
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if u.Role != "admin" {
		mine := []RegisteredAgent{}
		for _, a := range all {
			if strings.EqualFold(a.Owner, u.Name) {
				mine = append(mine, a)
			}
		}
		all = mine
	}
	writeJSON(w, map[string]any{"agents": all, "admin": u.Role == "admin"})
}

// consoleSuspendAgent: an admin or the agent's owner can suspend it (taking
// access away is always allowed); only an admin can lift a suspension.
func (s *Server) consoleSuspendAgent(suspend bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := s.requireUser(w, r)
		if !ok {
			return
		}
		ctx := r.Context()
		device, id := r.PathValue("gateway"), r.PathValue("id")
		var target *RegisteredAgent
		if list, err := s.store.Agents(ctx, device); err == nil {
			for i := range list {
				if list[i].ID == id {
					target = &list[i]
				}
			}
		}
		if target == nil {
			fail(w, http.StatusNotFound, "no such agent")
			return
		}
		owner := strings.EqualFold(target.Owner, u.Name)
		if u.Role != "admin" && (!suspend || !owner) {
			fail(w, http.StatusForbidden, "only an admin can lift a suspension; an owner can suspend their own agents")
			return
		}
		var body struct {
			Reason string `json:"reason"`
		}
		_ = decode(r, &body)
		if suspend && strings.TrimSpace(body.Reason) == "" {
			body.Reason = "suspended by " + u.Name
		}
		if err := s.store.SuspendAgent(ctx, device, id, suspend, body.Reason, u.Name); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.log.Info("agent suspension changed", "agent", id, "gateway", target.Gateway, "suspended", suspend, "by", u.Name)
		writeJSON(w, map[string]any{"id": id, "suspended": suspend})
	}
}
