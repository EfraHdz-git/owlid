package hubclient

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/hub"
)

// auditEvery is how often the daemon reports its audit chain to the hub.
const auditEvery = 5 * time.Minute

// auditBatch heads per request: well under the hub's body limit.
const auditBatch = 100

// UploadAudit reports every audit entry the hub has not verified yet:
// heads only (sequence, hashes, signatures), never the content.
func (c *Client) UploadAudit(ctx context.Context, store *audit.Store) (int64, error) {
	pub := store.PublicKey()
	if pub == nil {
		return 0, fmt.Errorf("audit store has no signing key")
	}
	if err := c.call(ctx, c.http, http.MethodPost, "/device/v1/audit/key",
		map[string]string{"key": base64.StdEncoding.EncodeToString(pub)}, nil); err != nil {
		return 0, err
	}
	var head hub.AuditState
	if err := c.call(ctx, c.http, http.MethodGet, "/device/v1/audit/head", nil, &head); err != nil {
		return 0, err
	}
	for {
		heads, err := store.HeadsAfter(ctx, head.Seq, auditBatch)
		if err != nil {
			return head.Seq, err
		}
		if len(heads) == 0 {
			return head.Seq, nil
		}
		if head.Seq > 0 && heads[0].PrevHash != head.Hash {
			// The hub verified a different history: the local log was rewritten
			// (or the hub's copy is not this device's). Never paper over it.
			return head.Seq, fmt.Errorf("local audit log diverges from the hub's verified copy after entry %d", head.Seq)
		}
		if err := c.call(ctx, c.http, http.MethodPost, "/device/v1/audit", map[string][]audit.Head{"heads": heads}, &head); err != nil {
			return head.Seq, err
		}
	}
}

// keepAuditReported uploads the audit chain periodically until ctx ends.
func (c *Client) keepAuditReported(ctx context.Context, store *audit.Store, log *slog.Logger) {
	for {
		if seq, err := c.UploadAudit(ctx, store); err != nil {
			log.Error("audit report to hub failed", "err", err, "verified_to", seq)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(auditEvery):
		}
	}
}

// ReportAudit starts periodic audit reporting in the background.
func (c *Client) ReportAudit(ctx context.Context, store *audit.Store, log *slog.Logger) {
	go c.keepAuditReported(ctx, store, log)
}
