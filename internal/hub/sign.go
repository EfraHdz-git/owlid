package hub

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// Decision is what the hub tells a daemon. The daemon verifies Signature
// with the hub key it pinned at `owlid login`, so a network attacker or a
// stolen device token cannot inject approvals. (A compromised hub could;
// phase 3c has the daemon verify the approver's passkey signature itself.)
type Decision struct {
	RequestID string    `json:"request_id"`
	DeviceID  string    `json:"device_id"`
	Approved  bool      `json:"approved"`
	By        string    `json:"by"`  // hub login name of the approver
	Via       string    `json:"via"` // how they decided: passkey or whatsapp
	At        time.Time `json:"at"`
	Signature string    `json:"signature"`
	// Evidence is the approver's passkey assertion (Evidence JSON) for
	// passkey decisions. It is not covered by the hub signature: it is
	// self-authenticating, and the daemon verifies it against the roster.
	Evidence json.RawMessage `json:"evidence,omitempty"`
	// Answers answer a question request (question text to option label).
	Answers map[string]string `json:"answers,omitempty"`
	// Cosigners are the earlier approvers of a two-person request (By made
	// the approval that completed it). Each carries its own passkey
	// evidence, which devices verify like By's.
	Cosigners []Cosign `json:"cosigners,omitempty"`
}

// Cosign is one earlier approval of a request that needs several.
type Cosign struct {
	By       string          `json:"by"`
	Evidence json.RawMessage `json:"evidence,omitempty"`
}

// Statement is the exact byte string a decision signature covers. Answers,
// when present, are covered too (v3; decisions without answers keep v2, so
// devices on an older version still verify them).
func (d Decision) Statement() []byte {
	if len(d.Cosigners) > 0 { // v4: who else approved is signed too
		answers, _ := json.Marshal(d.Answers)
		names := make([]string, len(d.Cosigners))
		for i, c := range d.Cosigners {
			names[i] = c.By
		}
		slices.Sort(names)
		return fmt.Appendf(nil, "owlid-decision/v4\n%s\n%s\n%t\n%s\n%s\n%d\n%s\n%s", d.RequestID, d.DeviceID, d.Approved, d.By, d.Via, d.At.Unix(), answers, strings.Join(names, ","))
	}
	if len(d.Answers) > 0 {
		answers, _ := json.Marshal(d.Answers) // map keys are sorted: canonical
		return fmt.Appendf(nil, "owlid-decision/v3\n%s\n%s\n%t\n%s\n%s\n%d\n%s", d.RequestID, d.DeviceID, d.Approved, d.By, d.Via, d.At.Unix(), answers)
	}
	return fmt.Appendf(nil, "owlid-decision/v2\n%s\n%s\n%t\n%s\n%s\n%d", d.RequestID, d.DeviceID, d.Approved, d.By, d.Via, d.At.Unix())
}

// How a decision was made.
const (
	ViaPasskey  = "passkey"
	ViaWhatsApp = "whatsapp"
)

// Verify checks a decision against the pinned hub public key.
func (d Decision) Verify(pub ed25519.PublicKey) error {
	sig, err := base64.StdEncoding.DecodeString(d.Signature)
	if err != nil || !ed25519.Verify(pub, d.Statement(), sig) {
		return errors.New("bad hub signature on decision")
	}
	return nil
}

// ApprovalChallenge binds a passkey assertion to one request, one action and
// the action the approver was shown (ActionDigest), so an assertion for one
// request can never approve another. The daemon recomputes it.
func ApprovalChallenge(requestID, action string, digest []byte, nonce []byte) []byte {
	h := sha256.New()
	fmt.Fprintf(h, "owlid-approval/v2\n%s\n%s\n%x\n", requestID, action, digest)
	h.Write(nonce)
	return h.Sum(nil)
}

// Signer holds the hub's Ed25519 key.
type Signer struct {
	priv ed25519.PrivateKey
}

// LoadOrCreateSigner reads the key from path, creating it on first run.
func LoadOrCreateSigner(path string) (*Signer, error) {
	if data, err := os.ReadFile(path); err == nil {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(raw) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s: not an Ed25519 seed", path)
		}
		return &Signer{priv: ed25519.NewKeyFromSeed(raw)}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return nil, err
	}
	return &Signer{priv: priv}, nil
}

// Public returns the base64 public key daemons pin.
func (s *Signer) Public() string {
	return base64.StdEncoding.EncodeToString(s.priv.Public().(ed25519.PublicKey))
}

// ButtonPayload is a WhatsApp button payload: "owlid:<action>:<request>:<mac>",
// the MAC binding action, request and the approver's phone.
func (s *Signer) ButtonPayload(action, requestID, phone string) string {
	return "owlid:" + action + ":" + requestID + ":" + s.buttonMAC(action, requestID, phone)
}

// CheckButtonPayload verifies a payload tapped from phone.
func (s *Signer) CheckButtonPayload(payload, phone string) (action, requestID string, ok bool) {
	parts := strings.Split(payload, ":")
	if len(parts) != 4 || parts[0] != "owlid" || (parts[1] != "approve" && parts[1] != "deny" && !answerAction.MatchString(parts[1])) {
		return "", "", false
	}
	want := s.buttonMAC(parts[1], parts[2], phone)
	return parts[1], parts[2], hmac.Equal([]byte(want), []byte(parts[3]))
}

func (s *Signer) buttonMAC(action, requestID, phone string) string {
	m := hmac.New(sha256.New, s.buttonKey())
	fmt.Fprintf(m, "owlid-button/v1\n%s\n%s\n%s", action, requestID, normPhone(phone))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))[:22]
}

// normPhone folds WhatsApp's Mexican mobile form (521...) into 52....
func normPhone(p string) string {
	p = strings.TrimPrefix(strings.TrimSpace(p), "+")
	if len(p) == 13 && strings.HasPrefix(p, "521") {
		p = "52" + p[3:]
	}
	return p
}

// Sign fills d.Signature.
func (s *Signer) Sign(d *Decision) {
	d.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, d.Statement()))
}

// buttonKey is the MAC key for WhatsApp button payloads, derived from the
// signing seed for this one purpose (the seed itself never keys a MAC).
func (s *Signer) buttonKey() []byte {
	m := hmac.New(sha256.New, s.priv.Seed())
	m.Write([]byte("owlid-button-key/v1"))
	return m.Sum(nil)
}
