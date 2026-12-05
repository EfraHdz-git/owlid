package hubclient

import (
	"context"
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
	r.Task = task.Clean(r.Task) // already clean; a second pass costs nothing
	return r
}

// UseTrust attaches the pinned-roster store used to verify passkeys.
func (c *Client) UseTrust(t *trust.Store) { c.trust = t }

// RefreshRoster fetches the hub's latest signed roster and pins it if it is
// trustworthy. It reports the pinned version afterwards.
func (c *Client) RefreshRoster(ctx context.Context) (int, error) {
	if c.trust == nil {
		return 0, errors.New("no trust store")
	}
	var sr hub.SignedRoster
	if err := c.call(ctx, c.http, http.MethodGet, "/device/v1/roster", nil, &sr); err != nil {
		if strings.Contains(err.Error(), "(404)") {
			return c.trust.Version(), nil // no roster signed yet
		}
		return c.trust.Version(), err
	}
	if _, err := c.trust.Accept(sr); err != nil {
		return c.trust.Version(), err
	}
	return c.trust.Version(), nil
}

// VerifyPasskey checks an approval against the approver's passkey and the
// pinned roster. If the key is unknown, it refreshes the roster once (a new
// approver may have been added and signed in since).
func (c *Client) VerifyPasskey(dec hub.Decision, req approval.Request) error {
	if c.trust == nil {
		return errors.New("passkey verification is not set up on this device")
	}
	out := outbound(req)
	err := c.trust.VerifyApproval(dec, out, c.link.User)
	if err != nil && strings.Contains(err.Error(), "roster") || err != nil && strings.Contains(err.Error(), "does not belong") {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, rerr := c.RefreshRoster(ctx); rerr == nil {
			err = c.trust.VerifyApproval(dec, out, c.link.User)
		}
	}
	return err
}

// keepRosterFresh refreshes the pinned roster until ctx ends.
func (c *Client) keepRosterFresh(ctx context.Context, log *slog.Logger) {
	if c.trust == nil {
		return
	}
	last := c.trust.Version()
	for {
		v, err := c.RefreshRoster(ctx)
		if err == nil && v > last && last > 0 && c.onRoster != nil {
			c.onRoster(v, c.trust.Admins()) // tell the developer: a roster change decides who may approve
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
	if c.trust == nil {
		return 0
	}
	return c.trust.Version()
}

// OnRosterChange is called when a newer team roster is pinned, with its
// version and admins. The daemon shows it to the developer: a roster decides
// who may approve high-risk actions, so a change should never be silent.
func (c *Client) OnRosterChange(fn func(version int, admins []string)) { c.onRoster = fn }
