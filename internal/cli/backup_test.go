package cli

import "testing"

func TestShortIDsAreUnique(t *testing.T) {
	got := shortIDs([]string{
		"01a223b6-1111-7000-8000-000000000000",
		"01a223b6-2222-7000-8000-000000000000",
		"0f3c2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b",
	})
	if got["01a223b6-1111-7000-8000-000000000000"] != "01a223b6-1" || got["01a223b6-2222-7000-8000-000000000000"] != "01a223b6-2" ||
		got["0f3c2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b"] != "0f3c2a1e" {
		t.Fatalf("%v", got)
	}
}
