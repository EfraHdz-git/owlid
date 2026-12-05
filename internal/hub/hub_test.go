package hub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
)

func TestRoutedApprovalEndToEnd(t *testing.T) {
	e := hubtest.NewEnv(t)
	junior := e.Person("jules", "junior")
	staff := e.Person("sam", "staff")
	senior := e.Person("sene", "senior")
	dev := e.Enroll(junior)

	dev.Escalate("req-1", "@staff")
	inbox := func(p *hubtest.Person) string {
		return string(p.Do(http.MethodGet, "/api/inbox", nil, false, 200)["open"])
	}
	if strings.Contains(inbox(junior), "req-1") || strings.Contains(inbox(senior), "req-1") || !strings.Contains(inbox(staff), "req-1") {
		t.Fatal("inbox routing: only staff (and above) see a request routed to @staff, never the requester")
	}
	junior.Decide("req-1", "approve", http.StatusForbidden) // separation of duties
	senior.Decide("req-1", "approve", http.StatusForbidden) // below the required role
	if len(dev.Decisions()) != 0 {
		t.Fatal("no decision yet")
	}
	staff.Decide("req-1", "approve", 200)
	staff.Decide("req-1", "deny", http.StatusConflict) // decided exactly once

	ds := dev.Decisions()
	if len(ds) != 1 || !ds[0].Approved || ds[0].By != "sam" || ds[0].Verify(e.HubKey) != nil {
		t.Fatalf("decision: %+v", ds)
	}
	forged := ds[0]
	forged.By = "jules"
	if forged.Verify(e.HubKey) == nil {
		t.Fatal("a changed decision must fail verification")
	}
	dev.Call(http.MethodPost, "/device/v1/ack", map[string][]string{"ids": {"req-1"}}, 200)
	if len(dev.Decisions()) != 0 {
		t.Fatal("acknowledged decisions are not redelivered")
	}
}

func TestAssertionIsBoundToOneRequestAndAction(t *testing.T) {
	e := hubtest.NewEnv(t)
	owner := e.Person("ana", "staff")
	dev := e.Enroll(owner)
	dev.Escalate("a-1")
	dev.Escalate("a-2")
	begin := owner.Post("/api/requests/a-1/decide/begin", map[string]string{"action": "deny"}, 200)
	assertion, err := owner.Auth.Get(begin["options"])
	if err != nil {
		t.Fatal(err)
	}
	ceremony := hubtest.Str(begin["ceremony"])
	// The same ceremony cannot approve instead, nor decide another request.
	owner.PostRaw("/api/requests/a-1/decide/finish?ceremony="+ceremony+"&action=approve", assertion, http.StatusBadRequest)
	begin = owner.Post("/api/requests/a-1/decide/begin", map[string]string{"action": "deny"}, 200)
	assertion, _ = owner.Auth.Get(begin["options"])
	owner.PostRaw("/api/requests/a-2/decide/finish?ceremony="+hubtest.Str(begin["ceremony"])+"&action=deny", assertion, http.StatusBadRequest)
	if len(dev.Decisions()) != 0 {
		t.Fatal("a misbound assertion decided something")
	}
}

func TestSoloRequestAndGuards(t *testing.T) {
	e := hubtest.NewEnv(t)
	owner := e.Person("olga", "senior")
	other := e.Person("otto", "admin")
	dev := e.Enroll(owner)

	dev.Escalate("solo-1") // away mode, no approvers: only the owner decides
	other.Decide("solo-1", "approve", http.StatusForbidden)
	owner.Decide("solo-1", "deny", 200)
	if ds := dev.Decisions(); len(ds) != 1 || ds[0].Approved {
		t.Fatalf("solo deny: %+v", ds)
	}

	// Another device cannot reuse a request id.
	dev2 := e.Enroll(other)
	dev2.Call(http.MethodPost, "/device/v1/requests", approval.Request{ID: "solo-1"}, http.StatusConflict)

	// Cross-site browser requests are refused.
	owner.Do(http.MethodPost, "/api/logout", []byte("{}"), false, http.StatusForbidden)
	// A revoked device token stops working.
	if err := e.Store.RevokeDevice(context.Background(), dev.ID); err != nil {
		t.Fatal(err)
	}
	dev.Call(http.MethodGet, "/device/v1/events?wait=0", nil, http.StatusUnauthorized)
	// Unknown invite.
	owner.Post("/api/register/begin", map[string]string{"invite": "nope"}, http.StatusNotFound)
}

func TestLongPollWakesOnDecision(t *testing.T) {
	e := hubtest.NewEnv(t)
	owner := e.Person("lia", "staff")
	dev := e.Enroll(owner)
	dev.Escalate("lp-1")
	got := make(chan []byte, 1)
	go func() { got <- dev.Call(http.MethodGet, "/device/v1/events?wait=20", nil, 200) }()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	owner.Decide("lp-1", "approve", 200)
	select {
	case body := <-got:
		if !strings.Contains(string(body), "lp-1") || time.Since(start) > 5*time.Second {
			t.Fatalf("long poll: %s after %s", body, time.Since(start))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("long poll did not wake")
	}
}

// A stop issued between two long polls (no wake can reach the device) is
// delivered at once by the next poll that says which controls it last saw.
func TestLongPollDeliversAMissedStop(t *testing.T) {
	e := hubtest.NewEnv(t)
	admin := e.Person("ad", "admin")
	dev := e.Enroll(e.Person("jo", "junior"))
	var first struct {
		Tag string `json:"controls_tag"`
	}
	_ = json.Unmarshal(dev.Call(http.MethodGet, "/device/v1/events?wait=0&controls=", nil, 200), &first)
	admin.Post("/api/console/devices/"+dev.ID+"/stop", map[string]any{"reason": "between polls"}, 200)
	start := time.Now()
	body := dev.Call(http.MethodGet, "/device/v1/events?wait=5&controls="+first.Tag, nil, 200)
	if time.Since(start) > 2*time.Second || !strings.Contains(string(body), "between polls") {
		t.Fatalf("the stop must arrive at once, not after the poll: %s after %s", body, time.Since(start))
	}
}
