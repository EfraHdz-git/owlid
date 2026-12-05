package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/hub"
)

func TestRosterDiffShowsWhatChanges(t *testing.T) {
	old := &hub.Roster{Version: 1, Entries: []hub.RosterEntry{
		{User: "ad", Role: "admin", Credentials: []hub.RosterCred{{ID: "AAAAAAAAAAAA"}}},
		{User: "jo", Role: "junior", Credentials: []hub.RosterCred{{ID: "JJJJ"}}},
		{User: "kim", Role: "senior"},
	}}
	cur := &hub.Roster{Version: 2, Entries: []hub.RosterEntry{
		{User: "ad", Role: "admin", Credentials: []hub.RosterCred{{ID: "AAAAAAAAAAAA"}, {ID: "EVILEVILEVILEVIL"}}},
		{User: "jo", Role: "admin", Credentials: []hub.RosterCred{{ID: "JJJJ"}}},
		{User: "new", Display: "New Person", Role: "junior"},
	}}
	got := strings.Join(rosterDiff(old, cur), "\n")
	for _, want := range []string{"~ ad: new passkey EVILEVILEV...", "~ jo: role junior -> admin", "can sign rosters", "+ new (New Person, junior)", "- kim (senior) removed"} {
		if !strings.Contains(got, want) {
			t.Errorf("diff misses %q:\n%s", want, got)
		}
	}
	if d := rosterDiff(old, old); len(d) != 0 {
		t.Fatalf("no change, no lines: %v", d)
	}
	// Only the admin's passkeys from the trusted roster may sign: one the
	// hub added under the admin's name is not offered.
	if ids := signerIDs(old, cur, "ad"); !slices.Equal(ids, []string{"AAAAAAAAAAAA"}) {
		t.Fatalf("signer ids: %v", ids)
	}
	if ids := signerIDs(old, cur, "jo"); ids != nil {
		t.Fatalf("a junior in the trusted roster cannot sign: %v", ids)
	}
}
