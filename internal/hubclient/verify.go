package hubclient

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/notify"
	"github.com/EfraHdz-git/owlid/internal/task"
	"github.com/EfraHdz-git/owlid/internal/trust"
)

// rosterRefresh is how often the daemon checks the hub for a newer signed
// team roster (it accepts one only if an admin it already trusts signed it).
const rosterRefresh = 10 * time.Minute

// outbound is the request exactly as it leaves the machine: class A data
// removed and the command redacted. The approval challenge commits to this
// form, so the daemon verifies against what the approver actually saw.
func outbound(r approval.Request) approval.Request {
	r.ToolCall = r.ToolCall.Shareable()
	r.ToolCall.Normalized.Command = notify.Redact(r.ToolCall.Normalized.Command)
	r.ToolCall.Intent = notify.Redact(r.ToolCall.Intent)
	r.Task = task.Clean(r.Task) // already clean; a second pass costs nothing
	return r
}

// UseTrust attaches the pinned-roster store used to verify passkeys.
func (c *Client) UseTrust(t *trust.Store) {
	c.hooksMu.Lock()
	defer c.hooksMu.Unlock()
	c.trustSt = t
}

// RefreshRoster fetches the hub's latest signed roster and pins it if it is
// trustworthy. It reports the pinned version afterwards.
func (c *Client) RefreshRoster(ctx context.Context) (int, error) {
	if c.getTrust() == nil {
		return 0, errors.New("no trust store")
	}
	var sr hub.SignedRoster
	if err := c.call(ctx, c.http, http.MethodGet, "/device/v1/roster", nil, &sr); err != nil {
		if strings.Contains(err.Error(), "(404)") {
			return c.getTrust().Version(), nil // no roster signed yet
		}
		return c.getTrust().Version(), err
	}
	if _, err := c.getTrust().Accept(sr); err != nil {
		return c.getTrust().Version(), err
	}
	return c.getTrust().Version(), nil
}

// VerifyPasskey checks an approval against the approver's passkey and the
// pinned roster. If the key is unknown, it refreshes the roster once (a new
// approver may have been added and signed in since).
func (c *Client) VerifyPasskey(dec hub.Decision, req approval.Request) error {
	if c.getTrust() == nil {
		return errors.New("passkey verification is not set up on this device")
	}
	out := outbound(req)
	err := c.getTrust().VerifyApproval(dec, out, c.link.User)
	if err != nil && strings.Contains(err.Error(), "roster") || err != nil && strings.Contains(err.Error(), "does not belong") {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, rerr := c.RefreshRoster(ctx); rerr == nil {
			err = c.getTrust().VerifyApproval(dec, out, c.link.User)
		}
	}
	return err
}

// keepRosterFresh refreshes the pinned roster until ctx ends.
func (c *Client) keepRosterFresh(ctx context.Context, log *slog.Logger) {
	last := -1 // the version when the trust store first appears (no notice for it)
	for {
		if c.getTrust() == nil { // attached later (owlid login): wait for it
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		if last < 0 {
			last = c.getTrust().Version()
		}
		v, err := c.RefreshRoster(ctx)
		if fn := c.onRoster(); err == nil && v > last && last > 0 && fn != nil {
			fn(v, c.getTrust().Admins()) // tell the developer: a roster change decides who may approve
		}
		if v > last {
			last = v
		}
		switch {
		case err != nil:
			log.Warn("team roster not refreshed", "err", err, "pinned_version", v)
		case v == 0:
			log.Warn("no signed team roster yet: high and critical approvals from the hub will be refused until an admin signs it")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(rosterRefresh):
		}
	}
}

// RosterVersion is the pinned team roster version (0: none yet).
func (c *Client) RosterVersion() int {
	if c.getTrust() == nil {
		return 0
	}
	return c.getTrust().Version()
}

// OnRosterChange is called when a newer team roster is pinned, with its
// version and admins. The daemon shows it to the developer: a roster decides
// who may approve high-risk actions, so a change should never be silent.
func (c *Client) OnRosterChange(fn func(version int, admins []string)) {
	c.hooksMu.Lock()
	defer c.hooksMu.Unlock()
	c.onRosterFn = fn
}

// RosterDraft fetches the exact roster bytes the hub would have an admin
// sign next (owlid admin sign roster).
func (c *Client) RosterDraft(ctx context.Context) ([]byte, error) {
	var out struct {
		Roster string `json:"roster"`
	}
	if err := c.call(ctx, c.http, http.MethodGet, "/device/v1/roster/draft", nil, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Roster)
}

// SignRoster posts a roster signed on this machine.
func (c *Client) SignRoster(ctx context.Context, roster []byte, a hub.Assertion) error {
	return c.call(ctx, c.http, http.MethodPost, "/device/v1/roster/sign",
		map[string]any{"roster": base64.StdEncoding.EncodeToString(roster), "assertion": a}, nil)
}
