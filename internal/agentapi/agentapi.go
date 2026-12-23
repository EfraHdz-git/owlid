// Package agentapi is Owlid's front door for autonomous agents: workflows,
// bots and agent frameworks that run on servers rather than in a coding
// agent's hook. A registered agent authenticates with its API key and
//
//   - asks for a decision before it acts (POST /v1/decide), from any
//     language or framework;
//   - reaches the company's MCP tools through Owlid (/mcp, MCP over HTTP),
//     which holds their credentials, so the agent never does.
//
// Both go through the daemon's policy, approvals and signed audit, with the
// agent's identity, owner, process and run on every entry. See
// docs/ARCHITECTURE.md section 8.1 and docs/deploy/agents.md.
package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/adapter/argx"
	"github.com/EfraHdz-git/owlid/internal/agents"
	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/gateway"
)

// Backend is what the API needs from the daemon.
type Backend interface {
	Decide(ctx context.Context, tc *event.ToolCall) event.Decision
	RequestState(id string) (approval.State, approval.Resolution)
	Company() *gateway.Company
	CallCompany(ctx context.Context, tc *event.ToolCall, server, tool string, args json.RawMessage) (event.Decision, *mcp.CallToolResult, error)
	Refuse(ctx context.Context, tc *event.ToolCall, ruleID, reason string) event.Decision
	Machine() string
}

// Header names agents use to describe the task they act in (MCP calls,
// where the body is the protocol's).
const (
	HeaderRunID      = "Owlid-Run-Id"
	HeaderOnBehalfOf = "Owlid-On-Behalf-Of"
	HeaderVia        = "Owlid-Via" // comma-separated, outermost first
)

// maxBody bounds a decide request.
const maxBody = 1 << 20

// Server serves the agent API.
type Server struct {
	backend  Backend
	registry *agents.Registry
	log      *slog.Logger
	ctx      context.Context // lifetime of the gateways

	mu       sync.Mutex
	gateways map[string]*gateway.Gateway // per agent id
	owners   map[string]owned            // request id -> agent that filed it
	mcp      http.Handler
}

// New returns an API server; ctx bounds the per-agent MCP gateways.
func New(ctx context.Context, b Backend, r *agents.Registry, log *slog.Logger) *Server {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Server{backend: b, registry: r, log: log, ctx: ctx, gateways: map[string]*gateway.Gateway{}, owners: map[string]owned{}}
	// Stateless: every request is authenticated on its own and served by
	// its agent's gateway, so no session can be borrowed by another agent.
	s.mcp = mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		a, ok := agentFrom(r.Context())
		if !ok {
			return nil
		}
		return s.gatewayFor(a)
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	return s
}

// Handler routes the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/whoami", s.whoami)
	mux.HandleFunc("POST /v1/decide", s.decide)
	mux.HandleFunc("GET /v1/requests/{id}", s.request)
	mux.Handle("/mcp", s.mcp)
	return s.authenticate(mux)
}

type agentKey struct{}

func agentFrom(ctx context.Context) (agents.Agent, bool) {
	a, ok := ctx.Value(agentKey{}).(agents.Agent)
	return a, ok
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			writeError(w, http.StatusUnauthorized, "send the agent's API key as Authorization: Bearer <key>")
			return
		}
		a, ok := s.registry.Authenticate(strings.TrimSpace(key))
		if !ok {
			s.log.Warn("agent api: key refused", "remote", r.RemoteAddr)
			writeError(w, http.StatusUnauthorized, "unknown or disabled agent key")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), agentKey{}, a)))
	})
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	a, _ := agentFrom(r.Context())
	writeJSON(w, http.StatusOK, map[string]string{"id": a.ID, "owner": a.Owner, "process": a.Process})
}

// Action is what an agent wants to do.
type Action struct {
	// Tool names the action: "erp.pay_invoice", "mcp__github__create_issue",
	// "Bash". Policies match it with tool globs.
	Tool string `json:"tool"`
	// Kind is one of mcp, web, shell, file_read, file_write, other
	// (default). A shell action is analyzed like a coding agent's command.
	Kind    event.Kind      `json:"kind,omitempty"`
	Args    json.RawMessage `json:"args,omitempty"`
	Command string          `json:"command,omitempty"` // shell only
	Paths   []string        `json:"paths,omitempty"`
	URLs    []string        `json:"urls,omitempty"`
}

// DecideRequest is the body of POST /v1/decide.
type DecideRequest struct {
	Action Action `json:"action"`
	// RunID ties the calls of one task together; a later approval allows
	// the same action once in the same run.
	RunID      string   `json:"run_id,omitempty"`
	OnBehalfOf string   `json:"on_behalf_of,omitempty"`
	Via        []string `json:"via,omitempty"`
}

// DecideResponse answers it. Outcome is allow, deny or pending: pending
// means a person must decide; poll the request (or wait for your own
// signal), then send the same action again with the same run_id.
type DecideResponse struct {
	ID        string     `json:"id"`
	Outcome   string     `json:"outcome"`
	Reason    string     `json:"reason"`
	RuleID    string     `json:"rule_id,omitempty"`
	Tier      event.Tier `json:"tier"`
	RequestID string     `json:"request_id,omitempty"`
	Approvers []string   `json:"approvers,omitempty"`
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	a, _ := agentFrom(r.Context())
	var req DecideRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	tc, err := s.toolCall(a, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	d := s.backend.Decide(r.Context(), tc)
	resp := DecideResponse{ID: tc.ID, Reason: d.Reason, RuleID: d.RuleID, Tier: d.Tier, Approvers: d.Approvers}
	switch d.Outcome {
	case event.OutcomeAllow:
		resp.Outcome = "allow"
	case event.OutcomePark:
		resp.Outcome, resp.RequestID = "pending", tc.ID
		resp.Reason = d.Reason + " Do not act yet. Poll GET /v1/requests/" + tc.ID +
			"; once it is approved, send the same action again with the same run_id."
		s.own(tc.ID, a.ID)
	default: // deny, and "ask", which no autonomous agent can show anyone
		resp.Outcome = "deny"
	}
	writeJSON(w, http.StatusOK, resp)
}

// toolCall builds the event the policy sees. Identity comes from the key,
// never from the body: the caller states only its task and chain.
func (s *Server) toolCall(a agents.Agent, req DecideRequest) (*event.ToolCall, error) {
	act := req.Action
	if strings.TrimSpace(act.Tool) == "" {
		return nil, errors.New("action.tool is required")
	}
	if act.Kind == "" {
		act.Kind = event.KindOther
	}
	if !act.Kind.Valid() || act.Kind == event.KindQuestion || act.Kind == event.KindSpawnAgent {
		return nil, errors.New("action.kind must be one of mcp, web, shell, file_read, file_write, other")
	}
	if act.Kind == event.KindShell && strings.TrimSpace(act.Command) == "" {
		return nil, errors.New("a shell action needs command")
	}
	var args map[string]any
	if len(act.Args) > 0 {
		if err := json.Unmarshal(act.Args, &args); err != nil {
			return nil, errors.New("action.args must be a JSON object")
		}
	}
	now := time.Now()
	tc := &event.ToolCall{
		ID: event.NewID(now), Time: now.UTC(), Agent: event.AgentService, Tool: act.Tool, Kind: act.Kind,
		Input: act.Args, Gateway: true, Presence: event.PresenceUnknown,
	}
	s.stamp(tc, a, req.RunID, req.OnBehalfOf, req.Via)
	tc.Normalized.Paths = append(argx.Strings(args, argx.PathKeys...), act.Paths...)
	tc.Normalized.URLs = append(argx.Strings(args, "url", "uri", "href", "endpoint"), act.URLs...)
	if act.Kind == event.KindShell {
		tc.Normalized.Command = act.Command
	} else {
		tc.Normalized.Command = gateway.Summary(act.Tool, args)
	}
	return tc, nil
}

// stamp sets who is acting: the registered agent, its owner and process,
// and the task it says it is part of.
func (s *Server) stamp(tc *event.ToolCall, a agents.Agent, run, onBehalfOf string, via []string) {
	tc.Principal = &event.Principal{ID: a.ID, Owner: a.Owner, Process: a.Process,
		RunID: clip(run), OnBehalfOf: clip(onBehalfOf), Via: clipAll(via)}
	tc.User, tc.MachineID = "agent:"+a.ID, s.backend.Machine()
	tc.SessionID = "agent:" + a.ID
	if run != "" {
		tc.SessionID += ":" + clip(run) // grants are bound to the session: the run
	}
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 128 {
		s = s[:128]
	}
	return s
}

func clipAll(in []string) []string {
	var out []string
	for _, s := range in {
		if s = clip(s); s != "" && len(out) < 16 {
			out = append(out, s)
		}
	}
	return out
}

func (s *Server) request(w http.ResponseWriter, r *http.Request) {
	a, _ := agentFrom(r.Context())
	id := r.PathValue("id")
	s.mu.Lock()
	o, ok := s.owners[id]
	s.mu.Unlock()
	if !ok || o.agent != a.ID { // another agent's request is not this one's business
		writeJSON(w, http.StatusNotFound, map[string]string{"request_id": id, "state": string(approval.StateUnknown)})
		return
	}
	state, res := s.backend.RequestState(id)
	out := map[string]string{"request_id": id, "state": string(state)}
	if res.By != "" {
		out["decided_by"] = res.By
	}
	if state == approval.StateApproved {
		out["next"] = "send the same action again with the same run_id: it will be allowed once"
	}
	writeJSON(w, http.StatusOK, out)
}

// gatewayFor returns the agent's MCP gateway: the company tools, each call
// decided by the daemon with the agent's identity.
func (s *Server) gatewayFor(a agents.Agent) *mcp.Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g, ok := s.gateways[a.ID]; ok {
		return g.MCPServer()
	}
	g := gateway.New(gateway.Options{Agent: event.AgentService, Log: s.log, Company: &companySource{s: s, id: a.ID}})
	s.gateways[a.ID] = g
	return g.Start(s.ctx)
}

// Close stops the per-agent gateways.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, g := range s.gateways {
		g.Close()
		delete(s.gateways, id)
	}
}
