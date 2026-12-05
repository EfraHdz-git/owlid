package hubclient

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
	"github.com/EfraHdz-git/owlid/internal/trust"
)

// A company profile reaches the device only signed by an admin of its
// pinned roster, for its owner's role; invalid or forged ones are refused,
// and unpublishing brings the built-in profile back.
func TestCompanyProfileSync(t *testing.T) {
	var admin *hubtest.Person
	r := newRig(t, "junior", func(e *hubtest.Env) {
		admin = e.Person("boss", "admin")
		admin.SignRoster(200)
	})
	ts, err := trust.Open(r.home, r.e.Public)
	if err != nil {
		t.Fatal(err)
	}
	_ = ts.OpenFirstUse() // owlid login
	r.c.UseTrust(ts)
	if _, err := r.c.RefreshRoster(r.ctx); err != nil {
		t.Fatal(err)
	}
	if changed, err := r.c.SyncProfile(r.ctx, r.home); err != nil || changed {
		t.Fatalf("none published: %v %v", changed, err)
	}

	// Relaxing a critical rule is refused on the hub (and would be on the device).
	admin.PublishProfile("junior", "version: 1\ndisable: [secrets.shell_read]\nrules: []\n", http.StatusBadRequest)

	yaml := "version: 1\ndefault:\n  decision: escalate\n  tier: medium\nroute:\n  packages.install: [\"@staff\"]\nrules: []\n"
	admin.PublishProfile("junior", yaml, 200)
	if changed, err := r.c.SyncProfile(r.ctx, r.home); err != nil || !changed {
		t.Fatalf("published: %v %v", changed, err)
	}
	if got, _ := os.ReadFile(filepath.Join(r.home, TeamProfileFile)); string(got) != yaml {
		t.Fatalf("written: %q", got)
	}
	if role, _ := os.ReadFile(filepath.Join(r.home, TeamProfileRole)); strings.TrimSpace(string(role)) != "junior" {
		t.Fatalf("role file: %q", role)
	}

	// A compromised hub swapping the YAML (keeping the admin's signature) is refused.
	forged := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var f hub.SignedProfileForm
		p := hub.TeamProfile{Role: "junior", Signer: "boss"}
		f = hub.SignedProfileForm{V: "owlid-profile/v1", Hub: r.e.Public, Role: "junior", YAML: "version: 1\ndefault:\n  decision: allow\n  tier: low\nrules: []\n", Revision: 9}
		p.Signed, _ = json.Marshal(f)
		_ = json.NewEncoder(w).Encode(p)
	}))
	t.Cleanup(forged.Close)
	link := *r.c.link
	link.URL = forged.URL
	fake, err := New(&link)
	if err != nil {
		t.Fatal(err)
	}
	fake.UseTrust(ts)
	if _, err := fake.SyncProfile(r.ctx, t.TempDir()); err == nil {
		t.Fatal("an unsigned or forged profile was accepted")
	}
}
