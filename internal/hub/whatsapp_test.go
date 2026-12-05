package hub_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
)

const relaySecret = "test-relay-secret"

// fakeWA records what the hub sends to the WhatsApp Cloud API.
type fakeWA struct {
	mu   sync.Mutex
	sent []map[string]any
}

func (f *fakeWA) handler(w http.ResponseWriter, r *http.Request) {
	var m map[string]any
	_ = json.NewDecoder(r.Body).Decode(&m)
	f.mu.Lock()
	f.sent = append(f.sent, m)
	f.mu.Unlock()
	_, _ = w.Write([]byte(`{"messages":[{"id":"wamid.test"}]}`))
}

// payloads waits for a template to phone and returns its button payloads
// by action ("approve", "deny").
func (f *fakeWA) payloads(t *testing.T, phone string) map[string]string {
	t.Helper()
	for range 100 {
		f.mu.Lock()
		for _, m := range f.sent {
			if m["to"] != phone || m["type"] != "template" {
				continue
			}
			out := map[string]string{}
			tpl := m["template"].(map[string]any)
			for _, c := range tpl["components"].([]any) {
				comp := c.(map[string]any)
				if comp["sub_type"] != "quick_reply" {
					continue
				}
				p := comp["parameters"].([]any)[0].(map[string]any)["payload"].(string)
				out[strings.Split(p, ":")[1]] = p
			}
			if len(out) == 0 {
				continue // a template without buttons (a notice): keep looking
			}
			f.mu.Unlock()
			return out
		}
		f.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no WhatsApp template sent to %s", phone)
	return nil
}

var relayN int

func relay(t *testing.T, e *hubtest.Env, from, payload string, secret string) int {
	t.Helper()
	relayN++ // real message ids are unique; the hub applies each one once
	body, _ := json.Marshal(map[string]any{"replies": []map[string]string{{"from": from, "payload": payload, "message_id": fmt.Sprintf("wamid.in.%d", relayN)}}})
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	req, _ := http.NewRequest(http.MethodPost, e.Srv.URL+"/whatsapp/v1/relay", bytes.NewReader(body))
	req.Header.Set("X-Owlid-Relay-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	res, err := e.Srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res.StatusCode
}

func buttonsEnv(t *testing.T) (*hubtest.Env, *fakeWA) {
	wa := &fakeWA{}
	api := httptest.NewServer(http.HandlerFunc(wa.handler))
	t.Cleanup(api.Close)
	e := hubtest.NewEnvWith(t, func(c *hub.Config) {
		c.WhatsApp = &config.WhatsApp{PhoneNumberID: "123", Token: "tok", Template: "plain", BaseURL: api.URL}
		c.Buttons = &hub.Buttons{TemplateQuick: "owlid_request_quick", TemplateReview: "owlid_request_review", RelaySecret: relaySecret}
	})
	return e, wa
}

func TestWhatsAppButtonsApproveMediumRisk(t *testing.T) {
	e, wa := buttonsEnv(t)
	junior := e.PersonWithPhone("jo", "junior", "525500000001")
	e.PersonWithPhone("st", "staff", "523329340419")
	dev := e.Enroll(junior)

	dev.EscalateTier("m-1", event.TierMedium, "@staff")
	p := wa.payloads(t, "523329340419")
	if p["approve"] == "" || p["deny"] == "" {
		t.Fatalf("medium risk must offer Approve and Deny buttons: %v", p)
	}
	// Another phone (here the requester's) cannot use the approver's button.
	if code := relay(t, e, "525500000001", p["approve"], relaySecret); code != 200 || len(dev.Decisions()) != 0 {
		t.Fatal("a button tapped from another phone decided the request")
	}
	// A forged relay is rejected outright.
	if code := relay(t, e, "5213329340419", p["approve"], "wrong-secret"); code != http.StatusUnauthorized {
		t.Fatalf("bad relay signature: %d", code)
	}
	// The approver's tap (WhatsApp reports Mexican mobiles as 521...) approves.
	if code := relay(t, e, "5213329340419", p["approve"], relaySecret); code != 200 {
		t.Fatalf("relay: %d", code)
	}
	ds := dev.Decisions()
	if len(ds) != 1 || !ds[0].Approved || ds[0].Via != hub.ViaWhatsApp || ds[0].By != "st" || ds[0].Verify(e.HubKey) != nil {
		t.Fatalf("decision: %+v", ds)
	}
	// A replayed tap does nothing more.
	relay(t, e, "5213329340419", p["deny"], relaySecret)
	if ds := dev.Decisions(); len(ds) != 1 || !ds[0].Approved {
		t.Fatal("a second tap changed a decided request")
	}
}

func TestWhatsAppButtonsCannotApproveHighRisk(t *testing.T) {
	e, wa := buttonsEnv(t)
	junior := e.Person("jo", "junior")
	e.PersonWithPhone("st", "staff", "523329340419")
	dev := e.Enroll(junior)

	dev.EscalateTier("h-1", event.TierHigh, "@staff")
	p := wa.payloads(t, "523329340419")
	if p["approve"] != "" || p["deny"] == "" {
		t.Fatalf("high risk offers Deny and a passkey review link only: %v", p)
	}
	// Even a validly signed approve payload is refused for high risk.
	e2 := strings.Replace(p["deny"], ":deny:", ":approve:", 1)
	relay(t, e, "5213329340419", e2, relaySecret)
	if len(dev.Decisions()) != 0 {
		t.Fatal("a high-risk request was approved by button")
	}
	relay(t, e, "5213329340419", p["deny"], relaySecret)
	if ds := dev.Decisions(); len(ds) != 1 || ds[0].Approved {
		t.Fatalf("deny by button: %+v", ds)
	}
}

// A captured relay body sent again does nothing: each WhatsApp message id
// is applied once.
func TestWhatsAppRelayReplayIgnored(t *testing.T) {
	e, wa := buttonsEnv(t)
	const phone = "523329340419"
	e.PersonWithPhone("st", "staff", phone)
	dev := e.Enroll(e.Person("jo", "junior"))
	dev.EscalateTier("rp-1", event.TierMedium, "@staff")
	deny := wa.payloads(t, phone)["deny"]
	body, _ := json.Marshal(map[string]any{"replies": []map[string]string{{"from": phone, "payload": deny, "message_id": "wamid.same"}}})
	send := func() {
		mac := hmac.New(sha256.New, []byte(relaySecret))
		mac.Write(body)
		req, _ := http.NewRequest(http.MethodPost, e.Srv.URL+"/whatsapp/v1/relay", bytes.NewReader(body))
		req.Header.Set("X-Owlid-Relay-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		res, err := e.Srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
	}
	send()
	send()
	n := 0
	wa.mu.Lock()
	for _, m := range wa.sent {
		if m["to"] == phone && m["type"] == "text" {
			n++
		}
	}
	wa.mu.Unlock()
	if n != 1 {
		t.Fatalf("the replayed tap must be ignored (one reply, not %d)", n)
	}
}
