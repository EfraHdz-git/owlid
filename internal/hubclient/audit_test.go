package hubclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
)

func auditStore(t *testing.T, key ed25519.PrivateKey, n int) *audit.Store {
	t.Helper()
	s, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	appendN(t, s, n, "ls")
	return s
}

func appendN(t *testing.T, s *audit.Store, n int, cmd string) {
	t.Helper()
	for range n {
		if _, err := s.Append(context.Background(), audit.Entry{Time: time.Now(),
			ToolCall: event.ToolCall{Tool: "Bash", Normalized: event.Normalized{Command: cmd}},
			Decision: event.Decision{Outcome: event.OutcomeAllow}}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditEscrow(t *testing.T) {
	e := hubtest.NewEnv(t)
	owner := e.Person("ana", "staff")
	dev := e.Enroll(owner)
	c, err := New(&Link{URL: e.Srv.URL, DeviceID: dev.ID, Token: dev.Token, User: dev.User, HubKey: e.KeyB64})
	if err != nil {
		t.Fatal(err)
	}
	c.http = &http.Client{Transport: e.Srv.Client().Transport}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	store := auditStore(t, key, 3)
	ctx := context.Background()

	if seq, err := c.UploadAudit(ctx, store); err != nil || seq != 3 {
		t.Fatalf("first upload: %d %v", seq, err)
	}
	appendN(t, store, 2, "go test")
	if seq, err := c.UploadAudit(ctx, store); err != nil || seq != 5 {
		t.Fatalf("continued upload: %d %v", seq, err)
	}
	if seq, err := c.UploadAudit(ctx, store); err != nil || seq != 5 {
		t.Fatalf("nothing new: %d %v", seq, err)
	}

	// A rewritten local history (same key, different entries) is detected.
	rewritten := auditStore(t, key, 7)
	if _, err := c.UploadAudit(ctx, rewritten); err == nil || !strings.Contains(err.Error(), "diverges") {
		t.Fatalf("rewritten log must be reported as divergent: %v", err)
	}
	// The hub keeps the first audit key: a stolen token cannot swap it.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	dev.Call(http.MethodPost, "/device/v1/audit/key", map[string]string{"key": base64.StdEncoding.EncodeToString(other)}, http.StatusConflict)
	// A forged signature and a gap are refused.
	heads, _ := store.HeadsAfter(ctx, 0, 10)
	forged := heads[4]
	forged.Seq, forged.PrevHash = 6, heads[4].Hash
	dev.Call(http.MethodPost, "/device/v1/audit", map[string]any{"heads": []audit.Head{forged}}, http.StatusConflict)
	gap := heads[4]
	gap.Seq = 9
	dev.Call(http.MethodPost, "/device/v1/audit", map[string]any{"heads": []audit.Head{gap}}, http.StatusConflict)
}

// A machine linked with a long local history reports all of it, in batches.
func TestAuditEscrowLongHistory(t *testing.T) {
	e := hubtest.NewEnv(t)
	dev := e.Enroll(e.Person("ana", "staff"))
	c, err := New(&Link{URL: e.Srv.URL, DeviceID: dev.ID, Token: dev.Token, User: dev.User, HubKey: e.KeyB64})
	if err != nil {
		t.Fatal(err)
	}
	c.http = &http.Client{Transport: e.Srv.Client().Transport}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	store := auditStore(t, key, 600)
	if seq, err := c.UploadAudit(context.Background(), store); err != nil || seq != 600 {
		t.Fatalf("long history: %d %v", seq, err)
	}
	// Older daemons send 500 heads at once; the hub accepts that size too.
	more := auditStore(t, key, 500)
	heads, _ := more.HeadsAfter(context.Background(), 0, 500)
	dev2 := e.Enroll(e.Person("bo", "staff"))
	pub := key.Public().(ed25519.PublicKey)
	dev2.Call(http.MethodPost, "/device/v1/audit/key", map[string]string{"key": base64.StdEncoding.EncodeToString(pub)}, http.StatusOK)
	dev2.Call(http.MethodPost, "/device/v1/audit", map[string]any{"heads": heads}, http.StatusOK)
}
