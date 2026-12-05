package trust_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
	"github.com/EfraHdz-git/owlid/internal/trust"
)

func latest(t *testing.T, e *hubtest.Env) hub.SignedRoster {
	t.Helper()
	sr, _, err := e.Store.LatestRoster(context.Background())
	if err != nil || sr == nil {
		t.Fatalf("no roster: %v", err)
	}
	return *sr
}

// forge builds a roster the way a compromised hub would: any content,
// signed by whichever passkey it controls.
func forge(t *testing.T, e *hubtest.Env, base hub.SignedRoster, signer *hubtest.Person, mutate func(*hub.Roster)) hub.SignedRoster {
	t.Helper()
	var r hub.Roster
	_ = json.Unmarshal(base.Roster, &r)
	r.Version++
	mutate(&r)
	data, _ := json.Marshal(r)
	return hub.SignedRoster{Roster: data, Signer: signer.Name, Assertion: signer.SignAs(hub.RosterChallenge(data))}
}

func TestRosterChainOfTrust(t *testing.T) {
	e := hubtest.NewEnv(t)
	ada := e.Person("ada", "admin")
	mal := e.Person("mal", "staff")
	mal.SignRoster(403) // the hub refuses non-admins
	ada.SignRoster(200)
	v1 := latest(t, e)

	dir := t.TempDir()
	s, err := trust.Open(dir, e.Public)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Accept(v1); ok || err == nil {
		t.Fatal("outside owlid login's first-use window, no first roster may be pinned")
	}
	_ = s.OpenFirstUse() // owlid login
	if ok, err := s.Accept(v1); !ok || err != nil {
		t.Fatalf("first roster (trust on first use): %v %v", ok, err)
	}
	if ok, _ := s.Accept(v1); ok {
		t.Fatal("the same version is not re-accepted")
	}
	// A compromised hub promotes mal to admin and has mal sign it.
	evil := forge(t, e, v1, mal, func(r *hub.Roster) {
		for i := range r.Entries {
			if r.Entries[i].User == "mal" {
				r.Entries[i].Role = "admin"
			}
		}
	})
	if ok, err := s.Accept(evil); ok || err == nil {
		t.Fatal("a roster signed by a non-admin of the pinned roster was accepted")
	}
	// It claims ada signed it, but with mal's key.
	evil.Signer = "ada"
	if ok, _ := s.Accept(evil); ok {
		t.Fatal("a signature by a key outside the pinned roster was accepted")
	}
	// A roster for another hub is refused.
	other := forge(t, e, v1, ada, func(r *hub.Roster) { r.Hub = "https://evil.example" })
	if ok, _ := s.Accept(other); ok {
		t.Fatal("a roster for another hub was accepted")
	}
	// A legitimate change signed by the pinned admin is accepted, and survives a reload.
	e.Person("newbie", "senior")
	ada.SignRoster(200)
	if ok, err := s.Accept(latest(t, e)); !ok || err != nil {
		t.Fatalf("v2 signed by the pinned admin: %v %v", ok, err)
	}
	if s.Version() != 2 {
		t.Fatalf("version %d", s.Version())
	}
}

func TestVerifyApprovalAgainstACompromisedHub(t *testing.T) {
	e := hubtest.NewEnv(t)
	junior := e.Person("jo", "junior")
	sam := e.Person("sam", "staff")
	sen := e.Person("sen", "senior")
	e.Person("ada", "admin").SignRoster(200)
	dev := e.Enroll(junior)
	s, _ := trust.Open(t.TempDir(), e.Public)
	_ = s.OpenFirstUse() // owlid login
	if _, err := s.Accept(latest(t, e)); err != nil {
		t.Fatal(err)
	}

	req := hubtest.ForcePush("p-1", event.TierHigh, "@staff")
	dev.EscalateTier("p-1", event.TierHigh, "@staff")
	sam.Decide("p-1", "approve", 200)
	ds := dev.Decisions()
	if len(ds) != 1 {
		t.Fatal("no decision")
	}
	good := ds[0]
	if err := s.VerifyApproval(good, req, "jo"); err != nil {
		t.Fatalf("a real staff passkey approval must verify: %v", err)
	}

	check := func(name string, dec hub.Decision, r *approval.Request, requester string) {
		t.Helper()
		rq := req
		if r != nil {
			rq = *r
		}
		if err := s.VerifyApproval(dec, rq, requester); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The hub reuses the evidence for another request.
	other := hubtest.ForcePush("p-2", event.TierHigh, "@staff")
	check("evidence moved to another request", good, &other, "jo")
	// The hub changes what is being approved.
	changed := req
	changed.ToolCall.Normalized.Command = "git push --force origin production"
	check("content changed after approval", good, &changed, "jo")
	// The hub claims someone else approved.
	renamed := good
	renamed.By = "ada"
	check("approver renamed", renamed, nil, "jo")
	// The hub drops the passkey evidence (a hub-only or WhatsApp approval).
	bare := good
	bare.Evidence = nil
	check("no passkey evidence", bare, nil, "jo")
	wa := good
	wa.Via = hub.ViaWhatsApp
	check("whatsapp for high risk", wa, nil, "jo")
	// The requester is the approver.
	check("self approval", good, nil, "sam")
	// The approver's role is too low for the route.
	adminOnly := req
	adminOnly.Hit.Approvers = []string{"@admin"}
	check("role below the route", good, &adminOnly, "jo")
	// The hub forges a whole approval with a passkey it controls (sen exists
	// but is only senior): even a valid signature over the right challenge fails.
	nonce := []byte("0123456789abcdef")
	forged := good
	forged.By = "sen"
	ev, _ := json.Marshal(hub.Evidence{Assertion: sen.SignAs(hub.ApprovalChallenge("p-1", "approve", hub.ActionDigest(req), nonce)),
		Nonce: "MDEyMzQ1Njc4OWFiY2RlZg"})
	forged.Evidence = ev
	check("forged by an under-privileged passkey", forged, nil, "jo")
}
