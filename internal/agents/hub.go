package agents

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Hub suspensions: a gateway linked to a hub reports its agents there and
// gets back the ones it must refuse (suspended by an admin or the owner, or
// orphaned because the owner left the team). They are kept on disk so a
// restart while the hub is unreachable does not lift them. A suspension
// only takes access away; the hub cannot enable anything.

// HubFile is where the hub's suspensions are kept, next to the registry.
func HubFile(registry string) string {
	return filepath.Join(filepath.Dir(registry), "agents-hub.json")
}

type hubState struct {
	Suspended map[string]string `json:"suspended"` // agent id -> reason
	All       string            `json:"all,omitempty"`
}

func (r *Registry) loadHubLocked() {
	data, err := os.ReadFile(HubFile(r.path))
	if err != nil {
		r.hub = hubState{}
		return
	}
	var h hubState
	if json.Unmarshal(data, &h) != nil {
		// Unreadable: fail closed rather than forget a suspension.
		h = hubState{All: "the hub's suspension list on this machine is unreadable"}
	}
	r.hub = h
}

// SetHubSuspensions replaces the hub's suspensions (id -> reason). all,
// when set, suspends every agent (the gateway was revoked from the hub).
func (r *Registry) SetHubSuspensions(suspended map[string]string, all string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := hubState{Suspended: suspended, All: all}
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	path := HubFile(r.path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return err
	}
	r.hub = h
	return nil
}

// HubSuspension returns why the hub suspended an agent ("" when it did not).
func (r *Registry) HubSuspension(id string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loadHubLocked()
	return r.hubReasonLocked(id)
}

func (r *Registry) hubReasonLocked(id string) string {
	if r.hub.All != "" {
		return r.hub.All
	}
	return r.hub.Suspended[id]
}

// LastUsed is when this process last accepted the agent's key (zero if
// not since it started); gateways report it for access reviews.
func (r *Registry) LastUsed(id string) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.used[id]
}

// ErrSuspended means the hub suspended the agent.
var ErrSuspended = errors.New("suspended by the hub")
