package hubclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/EfraHdz-git/owlid/internal/bundles"
	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/hub"
)

// catalogRefresh is how often the daemon asks the hub whether the company
// catalog or context changed (a 204 when it did not).
var catalogRefreshNS = func() *atomic.Int64 { v := new(atomic.Int64); v.Store(int64(30 * time.Second)); return v }()

// catalogRefresh is read by running watchers; tests shorten it (atomically).
func catalogRefresh() time.Duration { return time.Duration(catalogRefreshNS.Load()) }

// fetchVersioned GETs path?known=<known> into out; it reports false on 204.
func (c *Client) fetchVersioned(ctx context.Context, path string, known int, out any) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.link.URL+path+"?known="+strconv.Itoa(known), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.link.Token)
	res, err := c.http.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = res.Body.Close() }()
	switch res.StatusCode {
	case http.StatusNoContent:
		return false, nil
	case http.StatusOK:
		return true, json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(out)
	}
	if res.StatusCode == http.StatusUnauthorized {
		return false, ErrRevoked
	}
	return false, fmt.Errorf("hub %s: status %d", path, res.StatusCode)
}

// ErrRevoked means the hub no longer accepts this device: it was revoked
// or its owner was removed from the team.
var ErrRevoked = errors.New("this device was revoked or its owner removed from the team")

// FetchCatalog returns the company catalog for this device's owner, or nil
// when it is still at version known.
func (c *Client) FetchCatalog(ctx context.Context, known int) (*gateway.CompanyCatalog, error) {
	var cat gateway.CompanyCatalog
	if ok, err := c.fetchVersioned(ctx, "/device/v1/catalog", known, &cat); !ok || err != nil {
		return nil, err
	}
	return &cat, nil
}

// DeviceContext is the hub's context response: signed bundles.
type DeviceContext struct {
	Version int                `json:"version"`
	Bundles []hub.DeviceBundle `json:"bundles"`
}

// FetchContext returns the company bundles, verified, or nil when
// unchanged. Bundles that fail verification are left out and reported.
func (c *Client) FetchContext(ctx context.Context, known int) (*bundles.Context, []string, error) {
	var dc DeviceContext
	if ok, err := c.fetchVersioned(ctx, "/device/v1/context", known, &dc); !ok || err != nil {
		return nil, nil, err
	}
	bc, refused := c.verifyContext(dc)
	return &bc, refused, nil
}

// verifyContext keeps the bundles an admin of the pinned roster signed,
// built from the signed bytes only.
func (c *Client) verifyContext(dc DeviceContext) (bundles.Context, []string) {
	out := bundles.Context{Version: dc.Version, Bundles: []bundles.Bundle{}}
	var refused []string
	for _, db := range dc.Bundles {
		var f hub.SignedBundleForm
		err := errors.New("no trusted team roster on this device")
		if c.getTrust() != nil {
			err = c.getTrust().VerifyBundle(db.Signed, db.Signer, db.Assertion)
		}
		if err == nil {
			err = json.Unmarshal(db.Signed, &f)
		}
		if err == nil && (f.V != "owlid-bundle/v1" || f.Name != db.Name || f.Revision != db.Revision || f.Hub != c.getTrust().Origin()) {
			err = errors.New("signed form does not match")
		}
		if err != nil {
			refused = append(refused, db.Name+": "+err.Error())
			continue
		}
		out.Bundles = append(out.Bundles, bundles.Bundle{Name: f.Name, Title: f.Title, Description: f.Description, Kind: f.Kind,
			Content: f.Content, Classification: f.Classification, Agents: f.Agents, Revision: f.Revision})
	}
	return out, refused
}

// WatchCatalog applies the company catalog and context now and whenever
// they change.
func (c *Client) WatchCatalog(ctx context.Context, log *slog.Logger, apply func(gateway.CompanyCatalog), applyContext func(bundles.Context)) {
	known, knownCtx := -1, -1
	var last *bundles.Context // the latest verified knowledge, re-asserted every round
	for {
		cat, err := c.FetchCatalog(ctx, known)
		switch {
		case errors.Is(err, ErrRevoked):
			if known != -2 { // offboarded: withdraw the company's tools once
				apply(gateway.CompanyCatalog{Version: -2})
				known, knownCtx, last = -2, -2, nil
				log.Warn("removed from the hub: company tools and knowledge withdrawn from this machine's agents")
			}
			if applyContext != nil {
				// Every round, not once: a removal that failed (a file held
				// open by an editor on Windows) is retried; unchanged files
				// are not rewritten.
				applyContext(bundles.Context{Version: -2, Bundles: []bundles.Bundle{}})
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(catalogRefresh()):
			}
			continue
		case err != nil:
			log.Warn("company catalog not refreshed", "err", err)
		case cat != nil:
			known = cat.Version
			apply(*cat)
			log.Info("company catalog applied", "version", cat.Version, "servers", len(cat.Servers))
		}
		bc, refused, err := c.FetchContext(ctx, knownCtx)
		for _, r := range refused {
			log.Warn("company knowledge refused: not signed by an admin this device trusts", "bundle", r)
		}
		switch {
		case err != nil:
			log.Warn("company context not refreshed", "err", err)
		case bc != nil && applyContext != nil:
			knownCtx, last = bc.Version, bc
			applyContext(*bc)
			log.Info("company context applied", "version", bc.Version, "bundles", len(bc.Bundles))
		case last != nil && applyContext != nil:
			// Unchanged on the hub: rewrite only what was edited locally (an
			// agent deleting the company block from CLAUDE.md gets it back).
			applyContext(*last)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(catalogRefresh()):
		}
	}
}

// Lease borrows a company server's credential for an agent session.
func (c *Client) Lease(ctx context.Context, server, session string) (map[string]string, time.Time, error) {
	var l hub.Lease
	err := c.call(ctx, c.http, http.MethodPost, "/device/v1/credentials", map[string]string{"server": server, "session": session}, &l)
	return l.Headers, l.Expires, err
}
