// Package approval holds escalations that wait for a remote human, parks
// them when nobody answers in time, and turns late approvals into one-time
// grants. See docs/ARCHITECTURE.md section 5.2.3.
package approval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/policy"
)

// GrantTTL bounds how long a late approval stays usable.
const GrantTTL = 24 * time.Hour

// Request is an escalation waiting for (or parked awaiting) a human.
type Request struct {
	ID       string         `json:"id"`
	Created  time.Time      `json:"created"`
	ToolCall event.ToolCall `json:"tool_call"` // class A data removed
	Hit      policy.Hit     `json:"hit"`
	Parked   bool           `json:"parked"`
	// Requester is the person whose agent asked (the OS user today, the
	// hub identity in team mode).
	Requester string `json:"requester,omitempty"`
	// Task is the developer's latest request in the session, redacted and
	// short, for the lead agent. Set only when the notifier shares tasks
	// (the company turned on task context); otherwise it never leaves.
	Task string `json:"task,omitempty"`
}

// TaskSharer is a notifier that may carry the developer's task with a
// request. TaskFor returns it, or "" when task context is off.
type TaskSharer interface {
	TaskFor(tc *event.ToolCall) string
}

// ErrSelfApproval means the requester tried to approve a request that is
// routed to approvers.
var ErrSelfApproval = errors.New("a requester cannot approve their own request")

// samePerson compares identities, ignoring the surface prefix ("local:").
func samePerson(a, b string) bool {
	trim := func(s string) string {
		if i := strings.LastIndexByte(s, ':'); i >= 0 {
			s = s[i+1:]
		}
		return strings.ToLower(s)
	}
	return a != "" && b != "" && trim(a) == trim(b)
}

// Resolution is a human's answer.
type Resolution struct {
	Approved bool
	By       string
	Surface  event.Surface
	// Answers answer a question call (validated against its questions).
	Answers map[string]string
}

// Outcome of Escalate.
type Outcome struct {
	Resolution
	Parked bool // nobody answered within the hold; the request stays open
}

// Notifier tells a human about a request.
type Notifier interface {
	Notify(ctx context.Context, r Request) error
}

// ErrUnknown means the request does not exist (never existed, already
// decided, or expired).
var ErrUnknown = errors.New("no open request with that id")

type entry struct {
	req     Request
	key     string
	done    chan Resolution // buffered(1); receives the answer while waiting
	waiting bool
}

type grant struct {
	expires time.Time
	by      string
	answers map[string]string // for a question answered while parked
}

// Manager tracks open requests and grants. It is safe for concurrent use.
type Manager struct {
	notifier Notifier
	now      func() time.Time
	mu       sync.Mutex
	open     map[string]*entry
	grants   map[string]grant
	path     string // Persist: where parked requests and grants are saved
	// decided remembers recent answers by request id for callers that poll
	// (the agent API). Not persisted: after a restart the caller retries.
	decided map[string]decision
}

type decision struct {
	res Resolution
	at  time.Time
}

// State is where a request stands, for callers that poll.
type State string

const (
	StatePending  State = "pending"
	StateApproved State = "approved"
	StateDenied   State = "denied"
	StateUnknown  State = "unknown" // never existed, expired, or decided before a restart
)

// Lookup reports a request's state and, once decided, its answer.
func (m *Manager) Lookup(id string) (State, Resolution) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	if _, ok := m.open[id]; ok {
		return StatePending, Resolution{}
	}
	if d, ok := m.decided[id]; ok {
		if d.res.Approved {
			return StateApproved, d.res
		}
		return StateDenied, d.res
	}
	return StateUnknown, Resolution{}
}

// NewManager returns a manager that notifies through n. A nil notifier is
// allowed: requests can still be parked and approved locally.
func NewManager(n Notifier) *Manager {
	return &Manager{notifier: n, now: time.Now, open: map[string]*entry{}, grants: map[string]grant{}, decided: map[string]decision{}}
}

// Park records a request without notifying or waiting, for agents that
// cannot ask their user. A later approval becomes a one-time grant.
func (m *Manager) Park(tc *event.ToolCall, hit policy.Hit) Request {
	e := &entry{
		req: Request{ID: tc.ID, Created: m.now(), ToolCall: tc.Shareable(), Hit: hit, Parked: true, Requester: tc.User},
		key: GrantKey(tc),
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	m.open[e.req.ID] = e
	m.saveLocked()
	return e.req
}

// GrantKey identifies "the same action" across a retry: same session, kind
// and normalized target. Agent-written descriptions are deliberately ignored.
func GrantKey(tc *event.ToolCall) string {
	n := tc.Normalized
	h := sha256.New()
	for _, part := range []string{tc.User, tc.SessionID, string(tc.Kind), tc.Tool, n.Command,
		strings.Join(n.Paths, "\x00"), strings.Join(n.URLs, "\x00")} {
		h.Write([]byte(part))
		h.Write([]byte{0x1f})
	}
	if len(n.Questions) > 0 { // only then, so other keys stay as they were
		h.Write([]byte(event.QuestionText(n.Questions)))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TakeGrant consumes a one-time grant for tc, reporting who approved it.
func (m *Manager) TakeGrant(tc *event.ToolCall) (by string, ok bool) {
	by, _, ok = m.TakeGrantAnswers(tc)
	return by, ok
}

// TakeGrantAnswers is TakeGrant that also returns the answers of a question
// answered while it was parked.
func (m *Manager) TakeGrantAnswers(tc *event.ToolCall) (by string, answers map[string]string, ok bool) {
	key := GrantKey(tc)
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[key]
	if !ok {
		return "", nil, false
	}
	delete(m.grants, key)
	m.saveLocked()
	if m.now().After(g.expires) {
		return "", nil, false
	}
	return g.by, g.answers, true
}

// Escalate notifies a human and waits up to hold for the answer. If nobody
// answers, the request is parked and Outcome.Parked is set. A notifier error
// is returned so the caller can fall back to the agent's native prompt.
func (m *Manager) Escalate(ctx context.Context, tc *event.ToolCall, hit policy.Hit, hold time.Duration) (Request, Outcome, error) {
	return m.EscalateVia(ctx, tc, hit, hold, m.notifier)
}

// EscalateVia is Escalate through a specific notifier (for example only the
// hub, for requests routed to a group of approvers).
func (m *Manager) EscalateVia(ctx context.Context, tc *event.ToolCall, hit policy.Hit, hold time.Duration, n Notifier) (Request, Outcome, error) {
	e := &entry{
		req:     Request{ID: tc.ID, Created: m.now(), ToolCall: tc.Shareable(), Hit: hit, Requester: tc.User},
		key:     GrantKey(tc),
		done:    make(chan Resolution, 1),
		waiting: true,
	}
	if ts, ok := n.(TaskSharer); ok {
		e.req.Task = ts.TaskFor(tc)
	}
	m.mu.Lock()
	m.purgeLocked()
	m.open[e.req.ID] = e
	m.mu.Unlock()

	if n == nil {
		m.mu.Lock()
		delete(m.open, e.req.ID)
		m.mu.Unlock()
		return e.req, Outcome{}, errors.New("no notifier configured")
	}
	if err := n.Notify(ctx, e.req); err != nil {
		m.mu.Lock()
		delete(m.open, e.req.ID)
		m.mu.Unlock()
		return e.req, Outcome{}, err
	}

	timer := time.NewTimer(hold)
	defer timer.Stop()
	select {
	case res := <-e.done:
		return e.req, Outcome{Resolution: res}, nil
	case <-timer.C:
	case <-ctx.Done():
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case res := <-e.done: // answered at the last moment
		return e.req, Outcome{Resolution: res}, nil
	default:
	}
	e.waiting = false
	e.req.Parked = true
	m.saveLocked()
	return e.req, Outcome{Parked: true}, nil
}

// Resolve records a human's answer. A waiting request is answered directly;
// a parked one becomes a one-time grant (approve) or is closed (deny).
func (m *Manager) Resolve(id string, res Resolution) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	e, ok := m.open[id]
	if !ok {
		return ErrUnknown
	}
	if res.Approved && len(e.req.Hit.Approvers) > 0 && samePerson(res.By, e.req.Requester) {
		return ErrSelfApproval // the request stays open for a real approver
	}
	delete(m.open, id)
	m.decided[id] = decision{res: res, at: m.now()}
	if e.waiting {
		e.done <- res
		return nil
	}
	if res.Approved {
		m.grants[e.key] = grant{expires: m.now().Add(GrantTTL), by: res.By, answers: res.Answers}
	}
	m.saveLocked()
	return nil
}

// Withdraw removes an open request without deciding it (for example when
// the user returns to the desk and answers there instead).
func (m *Manager) Withdraw(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.open, id)
	m.saveLocked()
}

// Open lists requests that are waiting or parked, oldest first.
func (m *Manager) Open() []Request {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	out := make([]Request, 0, len(m.open))
	for _, e := range m.open {
		out = append(out, e.req)
	}
	slices.SortFunc(out, func(a, b Request) int { return a.Created.Compare(b.Created) })
	return out
}

// purgeLocked drops parked requests and grants older than GrantTTL.
func (m *Manager) purgeLocked() {
	cutoff := m.now().Add(-GrantTTL)
	for id, e := range m.open {
		if !e.waiting && e.req.Created.Before(cutoff) {
			delete(m.open, id)
		}
	}
	for id, d := range m.decided {
		if d.at.Before(cutoff) {
			delete(m.decided, id)
		}
	}
	now := m.now()
	for k, g := range m.grants {
		if now.After(g.expires) {
			delete(m.grants, k)
		}
	}
}
