package hubclient

import (
	"os"
	"runtime"
	"strings"
	"testing"
)

// The device token round-trips through hub.json; on Windows it is sealed
// with DPAPI on disk, and a plain token from before sealing is upgraded.
func TestDeviceTokenSealedAtRest(t *testing.T) {
	dir := t.TempDir()
	l := &Link{URL: "https://hub.example", DeviceID: "d1", Token: "owlid-device-secret-token", User: "jo", HubKey: "k"}
	if err := l.Save(dir); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(File(dir))
	if runtime.GOOS == "windows" && (strings.Contains(string(raw), "owlid-device-secret-token") || !strings.Contains(string(raw), "dpapi:")) {
		t.Fatalf("the token must be sealed on disk: %s", raw)
	}
	got, err := Load(dir)
	if err != nil || got.Token != "owlid-device-secret-token" {
		t.Fatalf("load: %+v %v", got, err)
	}
	// A plain token written by an older version still loads and is sealed.
	_ = os.WriteFile(File(dir), []byte(`{"url":"https://hub.example","device_id":"d1","token":"plain-old-token","user":"jo","hub_key":"k"}`), 0o600)
	if got, err := Load(dir); err != nil || got.Token != "plain-old-token" {
		t.Fatalf("plain load: %+v %v", got, err)
	}
	raw, _ = os.ReadFile(File(dir))
	if runtime.GOOS == "windows" && strings.Contains(string(raw), "plain-old-token") {
		t.Fatalf("the old plain token must be sealed after loading: %s", raw)
	}
}
