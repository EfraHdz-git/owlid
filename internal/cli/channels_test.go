package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/config"
)

// While a machine is linked to a hub, the daemon leaves WhatsApp to the
// hub (one message, with the lead agent's explanation); `owlid notify
// test` still tests the configured channel.
func TestDaemonLeavesWhatsAppToTheHub(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{WhatsApp: &config.WhatsApp{PhoneNumberID: "1", Token: "t", To: []string{"52"}, Template: "x"}}
	if ch := buildChannels(cfg, "laptop", dir, true); !ch.Has("whatsapp") {
		t.Fatal("not linked: the daemon must send WhatsApp itself")
	}
	link := `{"url":"https://hub.example.com","device_id":"d","token":"x","user":"me","hub_key":"AAAA"}`
	if err := os.WriteFile(filepath.Join(dir, "hub.json"), []byte(link), 0o600); err != nil {
		t.Fatal(err)
	}
	if ch := buildChannels(cfg, "laptop", dir, true); ch.Has("whatsapp") {
		t.Fatal("linked: the daemon still sends its own WhatsApp")
	}
	if ch := buildChannels(cfg, "laptop", dir, false); !ch.Has("whatsapp") {
		t.Fatal("notify test must still reach the configured WhatsApp")
	}
}
