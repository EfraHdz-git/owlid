package cli

import (
	"os"
	"testing"
)

// TestMain points the user's home at an empty folder for every test, so no
// test can reach a real daemon in ~/.owlid (supervisedDir falls back to it).
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "owlid-cli-home-")
	if err != nil {
		panic(err)
	}
	for _, v := range []string{"HOME", "USERPROFILE"} {
		_ = os.Setenv(v, home)
	}
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}
