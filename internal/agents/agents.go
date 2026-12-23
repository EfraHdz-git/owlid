// Package agents is the registry of autonomous agents: workflows, bots and
// agent frameworks that call Owlid's agent API instead of a coding agent's
// hook. Each one is a principal of its own, with a person accountable for
// it, a business process and an API key. Only a hash of the key is stored.
// See docs/ARCHITECTURE.md section 8.1.
package agents

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// KeyPrefix starts every agent API key, so secret scanners can find them.
const KeyPrefix = "owlid_agent_"

// Agent is one registered autonomous agent.
type Agent struct {
	ID          string    `json:"id"`
	Owner       string    `json:"owner"`             // the accountable person
	Process     string    `json:"process,omitempty"` // business process it runs in
	Description string    `json:"description,omitempty"`
	Created     time.Time `json:"created"`
	Disabled    bool      `json:"disabled,omitempty"`
	KeyHash     string    `json:"key_hash"` // sha256 of the API key, hex
	KeyHint     string    `json:"key_hint"` // last characters, to tell keys apart
	// Tools are the company MCP tools the agent may use through /mcp, as
	// globs on "server__tool" ("erp__*", "mail__send"). None by default.
	Tools []string `json:"tools,omitempty"`
}

// AllowsTool reports whether the agent was granted a company tool.
func (a Agent) AllowsTool(server, tool string) bool {
	name := server + "__" + tool
	return slices.ContainsFunc(a.Tools, func(p string) bool {
		ok, _ := path.Match(p, name)
		return ok
	})
}

// ValidTools checks tool grant globs.
func ValidTools(globs []string) error {
	for _, g := range globs {
		if g == "" || strings.ContainsAny(g, " \t,") {
			return fmt.Errorf("tool grant %q: use globs like erp__* or mail__send", g)
		}
		if _, err := path.Match(g, ""); err != nil {
			return fmt.Errorf("tool grant %q: %w", g, err)
		}
	}
	return nil
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// ValidID reports whether id can name an agent: lowercase letters, digits
// and hyphens.
func ValidID(id string) bool { return idPattern.MatchString(id) }

// ErrUnknown means no agent has that id.
var ErrUnknown = errors.New("no agent with that id")

// Registry is the agents file (agents.json in the Owlid folder). The
// daemon reads it again when it changes, so `owlid agents` takes effect
// without a restart. Agents cannot edit it: the Owlid folder is protected
// by the owlid.tamper rule.
type Registry struct {
	path string
	now  func() time.Time

	mu     sync.Mutex
	mod    time.Time
	size   int64
	agents []Agent
	hub    hubState             // suspensions from the hub (hub.go)
	used   map[string]time.Time // last accepted key, this process only
}

// Open returns the registry stored at path (missing means empty).
func Open(path string) *Registry {
	return &Registry{path: path, now: time.Now, used: map[string]time.Time{}}
}

// File is where the registry lives in an Owlid state folder.
func File(stateDir string) string { return filepath.Join(stateDir, "agents.json") }

func (r *Registry) loadLocked() error {
	st, err := os.Stat(r.path)
	if errors.Is(err, os.ErrNotExist) {
		r.agents, r.mod, r.size = nil, time.Time{}, 0
		return nil
	}
	if err != nil {
		return err
	}
	if st.ModTime().Equal(r.mod) && st.Size() == r.size && r.agents != nil {
		return nil
	}
	data, err := os.ReadFile(r.path)
	if err != nil {
		return err
	}
	var list []Agent
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("%s: %w", r.path, err)
	}
	if list == nil {
		list = []Agent{}
	}
	r.agents, r.mod, r.size = list, st.ModTime(), st.Size()
	return nil
}

func (r *Registry) saveLocked() error {
	data, err := json.MarshalIndent(r.agents, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, r.path); err != nil {
		return err
	}
	r.mod = time.Time{} // read it back next time
	return nil
}

// List returns every agent, sorted by id.
func (r *Registry) List() ([]Agent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.loadLocked(); err != nil {
		return nil, err
	}
	out := slices.Clone(r.agents)
	slices.SortFunc(out, func(a, b Agent) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// Get returns the agent with that id.
func (r *Registry) Get(id string) (Agent, error) {
	list, err := r.List()
	if err != nil {
		return Agent{}, err
	}
	for _, a := range list {
		if a.ID == id {
			return a, nil
		}
	}
	return Agent{}, ErrUnknown
}

// Add registers an agent and returns its API key, which is shown once and
// never stored.
func (r *Registry) Add(a Agent) (key string, err error) {
	if !ValidID(a.ID) {
		return "", fmt.Errorf("agent id %q: use 2 to 63 lowercase letters, digits and hyphens", a.ID)
	}
	if strings.TrimSpace(a.Owner) == "" {
		return "", errors.New("every agent needs an owner: the person accountable for what it does")
	}
	if err := ValidTools(a.Tools); err != nil {
		return "", err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.loadLocked(); err != nil {
		return "", err
	}
	if slices.ContainsFunc(r.agents, func(x Agent) bool { return x.ID == a.ID }) {
		return "", fmt.Errorf("agent %q already exists (use rotate for a new key)", a.ID)
	}
	key, a.KeyHash, a.KeyHint = newKey()
	a.Created, a.Disabled = r.now().UTC(), false
	r.agents = append(r.agents, a)
	return key, r.saveLocked()
}

// Rotate replaces an agent's key; the old one stops working at once.
func (r *Registry) Rotate(id string) (string, error) {
	var key string
	err := r.update(id, func(a *Agent) { key, a.KeyHash, a.KeyHint = newKey() })
	return key, err
}

// SetTools replaces the company tools an agent may use.
func (r *Registry) SetTools(id string, globs []string) error {
	if err := ValidTools(globs); err != nil {
		return err
	}
	return r.update(id, func(a *Agent) { a.Tools = slices.Clone(globs) })
}

// SetDisabled turns an agent off (its key is refused) or back on.
func (r *Registry) SetDisabled(id string, disabled bool) error {
	return r.update(id, func(a *Agent) { a.Disabled = disabled })
}

// Remove deletes an agent. Its audit history stays.
func (r *Registry) Remove(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.loadLocked(); err != nil {
		return err
	}
	i := slices.IndexFunc(r.agents, func(x Agent) bool { return x.ID == id })
	if i < 0 {
		return ErrUnknown
	}
	r.agents = slices.Delete(r.agents, i, i+1)
	return r.saveLocked()
}

func (r *Registry) update(id string, f func(*Agent)) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.loadLocked(); err != nil {
		return err
	}
	i := slices.IndexFunc(r.agents, func(x Agent) bool { return x.ID == id })
	if i < 0 {
		return ErrUnknown
	}
	f(&r.agents[i])
	return r.saveLocked()
}

// Authenticate returns the enabled agent the key belongs to; an agent the
// hub suspended is refused.
func (r *Registry) Authenticate(key string) (Agent, bool) {
	if !strings.HasPrefix(key, KeyPrefix) {
		return Agent{}, false
	}
	sum := sha256.Sum256([]byte(key))
	want := hex.EncodeToString(sum[:])
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.loadLocked() != nil {
		return Agent{}, false
	}
	var found Agent
	ok := false
	for _, a := range r.agents { // compare every entry: no early exit to time
		if subtle.ConstantTimeCompare([]byte(a.KeyHash), []byte(want)) == 1 {
			found, ok = a, true
		}
	}
	if !ok || found.Disabled {
		return Agent{}, false
	}
	r.loadHubLocked()
	if r.hubReasonLocked(found.ID) != "" {
		return Agent{}, false
	}
	r.used[found.ID] = r.now().UTC()
	return found, true
}

func newKey() (key, hash, hint string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	key = KeyPrefix + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(key))
	return key, hex.EncodeToString(sum[:]), key[len(key)-4:]
}
