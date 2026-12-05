package hub_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
)

// An admin's own machine fetches the roster draft and posts it signed with
// the admin's passkey; the hub accepts only that exact draft, signed by one
// of the admin's passkeys.
func TestRosterSignedFromTheCLI(t *testing.T) {
	e := hubtest.NewEnv(t)
	ad := e.Person("ad", "admin")
	jo := e.Person("jo", "junior")
	adDev, joDev := e.Enroll(ad), e.Enroll(jo)

	joDev.Call(http.MethodGet, "/device/v1/roster/draft", nil, 403) // only an admin's machine
	var draft struct {
		Roster  string `json:"roster"`
		Version int    `json:"version"`
	}
	_ = json.Unmarshal(adDev.Call(http.MethodGet, "/device/v1/roster/draft", nil, 200), &draft)
	data, _ := base64.StdEncoding.DecodeString(draft.Roster)
	if draft.Version != 1 || !strings.Contains(string(data), `"user":"jo"`) {
		t.Fatalf("draft: %+v %s", draft, data)
	}
	sign := func(dev *hubtest.Device, roster []byte, a hub.Assertion, want int) {
		t.Helper()
		dev.Call(http.MethodPost, "/device/v1/roster/sign", map[string]any{"roster": base64.StdEncoding.EncodeToString(roster), "assertion": a}, want)
	}
	// A roster the hub did not draft (an admin slipped in) is refused.
	tampered := []byte(strings.Replace(string(data), `"role":"junior"`, `"role":"admin"`, 1))
	sign(adDev, tampered, ad.SignAs(hub.RosterChallenge(tampered)), 409)
	// Someone else's passkey cannot sign as the admin.
	sign(adDev, data, jo.SignAs(hub.RosterChallenge(data)), 409)
	// A signature over other bytes does not verify.
	sign(adDev, data, ad.SignAs(hub.RosterChallenge(tampered)), 409)
	sign(adDev, data, ad.SignAs(hub.RosterChallenge(data)), 200)

	var latest hub.SignedRoster
	_ = json.Unmarshal(joDev.Call(http.MethodGet, "/device/v1/roster", nil, 200), &latest)
	if latest.Signer != "ad" || string(latest.Roster) != string(data) {
		t.Fatalf("devices get the CLI-signed roster: %+v", latest)
	}
}
