// Package event defines Owlid's canonical, agent-independent event model.
//
// Agent adapters translate agent-specific hook payloads into these types and
// every other package works only with them. See docs/ARCHITECTURE.md section 6.
package event

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Agent identifies the AI coding agent that produced a tool call.
type Agent string

const (
	AgentClaudeCode  Agent = "claude-code"
	AgentCodex       Agent = "codex"
	AgentGeminiCLI   Agent = "gemini-cli"
	AgentCursor      Agent = "cursor"
	AgentAntigravity Agent = "antigravity"
	AgentCopilot     Agent = "copilot"
	AgentShim        Agent = "shim"
	// AgentMCP is an MCP client of the gateway that did not say which agent it is.
	AgentMCP Agent = "mcp"
	// AgentService is an autonomous agent (a registered principal) calling
	// the agent API: a workflow, a bot, an agent framework on a server.
	AgentService Agent = "service"
)

// Valid reports whether a is a known agent.
func (a Agent) Valid() bool {
	return oneOf(a, AgentClaudeCode, AgentCodex, AgentGeminiCLI, AgentCursor, AgentAntigravity, AgentCopilot, AgentShim, AgentMCP, AgentService)
}

// NativePrompt reports whether the agent can ask its user to confirm this
// call when a hook requests it. Callers must never send "ask" otherwise:
// Codex treats an unsupported "ask" as a failed hook and runs the tool, and
// Cursor ignores it outside shell and MCP calls. Unknown agents have none.
func (tc *ToolCall) NativePrompt() bool {
	if tc.Gateway {
		return false
	}
	switch tc.Agent {
	case AgentClaudeCode:
		return true
	}
	return false
}

// Kind is the agent-independent category of a tool call. Policies match on
// Kind so one rule covers every agent's shell, file and web tools.
type Kind string

const (
	KindShell      Kind = "shell"
	KindFileRead   Kind = "file_read"
	KindFileWrite  Kind = "file_write"
	KindWeb        Kind = "web"
	KindMCP        Kind = "mcp"
	KindSpawnAgent Kind = "spawn_agent"
	KindQuestion   Kind = "question"
	KindOther      Kind = "other"
)

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool {
	return oneOf(k, KindShell, KindFileRead, KindFileWrite, KindWeb, KindMCP, KindSpawnAgent, KindQuestion, KindOther)
}

// Presence is whether the developer is at the machine when the call happens.
type Presence string

const (
	PresencePresent Presence = "present"
	PresenceAway    Presence = "away"
	PresenceUnknown Presence = "unknown"
)

// Valid reports whether p is a known presence state.
func (p Presence) Valid() bool {
	return oneOf(p, PresencePresent, PresenceAway, PresenceUnknown)
}

// Repo describes the git repository a call runs in, when there is one.
type Repo struct {
	Root   string `json:"root"`
	Remote string `json:"remote,omitempty"`
	Branch string `json:"branch,omitempty"`
}

// Normalized holds the parts of a tool call that policies evaluate.
type Normalized struct {
	Command string `json:"command,omitempty"`
	// Shell is the dialect of Command: "" (POSIX shell) or "powershell".
	Shell string   `json:"shell,omitempty"`
	Paths []string `json:"paths,omitempty"`
	URLs  []string `json:"urls,omitempty"`
	// Questions an agent asks (kind question), with their option labels.
	Questions []Question `json:"questions,omitempty"`
}

// ToolCall is one action an agent wants to take.
type ToolCall struct {
	ID              string     `json:"id"`
	Time            time.Time  `json:"time"`
	Agent           Agent      `json:"agent"`
	AgentVersion    string     `json:"agent_version,omitempty"`
	SessionID       string     `json:"session_id"`
	ParentSessionID string     `json:"parent_session_id,omitempty"`
	MachineID       string     `json:"machine_id"`
	User            string     `json:"user"`
	Cwd             string     `json:"cwd"`
	Repo            *Repo      `json:"repo,omitempty"`
	Tool            string     `json:"tool"`
	Kind            Kind       `json:"kind"`
	Normalized      Normalized `json:"normalized"`
	Presence        Presence   `json:"presence"`
	// Gateway marks a call that came through Owlid's MCP gateway rather than
	// the agent's own hook: it has no native prompt to fall back on.
	Gateway bool `json:"gateway,omitempty"`
	// Intent is what the agent says the call is for, in its own words (Claude
	// Code's "description" of a command). It is the agent's claim, never
	// evidence: approval screens show it as "the agent says" next to the
	// exact action. Clipped by SetIntent.
	Intent string `json:"intent,omitempty"`
	// Principal identifies the registered autonomous agent behind a call
	// from the agent API, and who it acts for. Nil for coding agents, whose
	// identity is the developer (User).
	Principal *Principal `json:"principal,omitempty"`

	// Input is the agent-native tool input. It is data class A: it never
	// leaves the machine. Use Shareable before sending a ToolCall anywhere.
	Input json.RawMessage `json:"input,omitempty"`
	// Transcript is the session transcript's path on this machine (class A,
	// removed by Shareable); the lead agent's task context is read from it.
	Transcript string `json:"transcript,omitempty"`
}

// Principal is a registered autonomous agent: its own identity, the person
// accountable for it, and the chain it acts through in this call.
type Principal struct {
	ID      string `json:"id"`                // registry name, e.g. "invoice-bot"
	Owner   string `json:"owner"`             // the accountable person
	Process string `json:"process,omitempty"` // business process, e.g. "accounts-payable"
	// RunID ties every call of one task together (grants are bound to it).
	RunID string `json:"run_id,omitempty"`
	// OnBehalfOf is the person or agent the run acts for, as the caller states it.
	OnBehalfOf string `json:"on_behalf_of,omitempty"`
	// Via lists agents that called this one for the task, outermost first,
	// as the caller states them.
	Via []string `json:"via,omitempty"`
}

// SetIntent records the agent's stated purpose, on one line and at most
// 200 characters.
func (tc *ToolCall) SetIntent(s string) {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:197]) + "..."
	}
	tc.Intent = s
}

// Shareable returns a copy of the call without class A data, safe to queue
// for the hub. The receiver is not modified.
func (tc ToolCall) Shareable() ToolCall {
	out := tc
	out.Input = nil
	out.Transcript = ""
	if tc.Repo != nil {
		r := *tc.Repo
		out.Repo = &r
	}
	out.Normalized.Paths = slices.Clone(tc.Normalized.Paths)
	out.Normalized.URLs = slices.Clone(tc.Normalized.URLs)
	out.Normalized.Questions = slices.Clone(tc.Normalized.Questions)
	if tc.Principal != nil {
		p := *tc.Principal
		p.Via = slices.Clone(p.Via)
		out.Principal = &p
	}
	return out
}

// Outcome is what the hook adapter tells the agent.
type Outcome string

const (
	OutcomeAllow Outcome = "allow"
	OutcomeDeny  Outcome = "deny"
	// OutcomeAsk hands the decision to the agent's native permission prompt.
	OutcomeAsk Outcome = "ask"
	// OutcomePark denies now and keeps the request open for a later one-time grant.
	OutcomePark Outcome = "park"
)

// Valid reports whether o is a known outcome.
func (o Outcome) Valid() bool {
	return oneOf(o, OutcomeAllow, OutcomeDeny, OutcomeAsk, OutcomePark)
}

// Tier is the risk level of a call, assigned by the rule that matched it.
type Tier string

const (
	TierLow      Tier = "low"
	TierMedium   Tier = "medium"
	TierHigh     Tier = "high"
	TierCritical Tier = "critical"
)

var tierOrder = []Tier{TierLow, TierMedium, TierHigh, TierCritical}

// Rank orders tiers by severity (low = 0). Unknown tiers rank as critical so
// a malformed value can never weaken a decision.
func (t Tier) Rank() int {
	if i := slices.Index(tierOrder, t); i >= 0 {
		return i
	}
	return len(tierOrder) - 1
}

// Valid reports whether t is a known tier.
func (t Tier) Valid() bool { return slices.Contains(tierOrder, t) }

// MaxTier returns the more severe of two tiers.
func MaxTier(a, b Tier) Tier {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// DecidedBy names who or what made a decision.
type DecidedBy string

const (
	DecidedByRules     DecidedBy = "rules"
	DecidedByGrant     DecidedBy = "grant"
	DecidedByLeadAgent DecidedBy = "lead-agent"
	DecidedBySnapshot  DecidedBy = "snapshot"
	DecidedByNative    DecidedBy = "native"
)

// DecidedByHuman returns the DecidedBy value for a specific person.
func DecidedByHuman(id string) DecidedBy { return DecidedBy("human:" + id) }

// Surface is where a human decision was made. Empty for automatic decisions.
type Surface string

const (
	SurfaceHook     Surface = "hook"
	SurfaceLocalUI  Surface = "local-ui"
	SurfacePasskey  Surface = "passkey"
	SurfaceWhatsApp Surface = "whatsapp"
	SurfaceMCPApp   Surface = "mcp-app"
	SurfaceMCPCode  Surface = "mcp-code"
	SurfaceSlack    Surface = "slack"
	SurfaceNtfy     Surface = "ntfy"
	SurfaceNative   Surface = "native"
	SurfaceHubPage  Surface = "hub-page" // answered on the hub's request page
)

// Decision is the verdict for one ToolCall.
type Decision struct {
	ToolCallID string    `json:"tool_call_id"`
	Outcome    Outcome   `json:"outcome"`
	Reason     string    `json:"reason"`
	RuleID     string    `json:"rule_id,omitempty"`
	Tier       Tier      `json:"tier"`
	DecidedBy  DecidedBy `json:"decided_by"`
	Surface    Surface   `json:"surface,omitempty"`
	LatencyMS  int64     `json:"latency_ms"`
	// Approvers names the groups that must decide (profiles, team mode).
	// When set, the requester can never approve the request themselves.
	Approvers []string `json:"approvers,omitempty"`
	// Answers answer a question call (question text to option label), when
	// a person or the lead agent answered it remotely.
	Answers map[string]string `json:"answers,omitempty"`
}

func oneOf[T comparable](v T, set ...T) bool { return slices.Contains(set, v) }

// NewID returns a unique, roughly time-ordered identifier: 12 hex digits of
// milliseconds followed by 16 random hex digits.
func NewID(now time.Time) string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails on supported platforms
	return fmt.Sprintf("%012x%s", now.UnixMilli(), hex.EncodeToString(b[:]))
}
