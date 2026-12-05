// Package trust is the daemon's own check of hub decisions: it pins a team
// roster signed by an admin's passkey and verifies approvers' passkey
// assertions itself, so a compromised hub cannot approve high or critical
// actions. It never trusts anything only because the hub said so.
package trust

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/hub"
)

// Store holds the pinned roster (roster.json in the state directory).
type Store struct {
	path   string
	origin string // hub origin, e.g. https://owlid.codetrend.com
	rpID   string // its host name (passkeys are bound to it)

	mu       sync.Mutex
	signed   *hub.SignedRoster
	roster   *hub.Roster
	firstUse bool // a first roster may be pinned (opened by owlid login)
}

// firstUseMarker exists from `owlid login` until the first roster is
// pinned. Outside that window a device without a pinned roster pins
// nothing: a lost roster.json does not reopen trust on first use.
const firstUseMarker = "roster-first-use"

// OpenFirstUse opens the trust-on-first-use window (owlid login only).
func (s *Store) OpenFirstUse() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.firstUse = true
	return os.WriteFile(filepath.Join(filepath.Dir(s.path), firstUseMarker), []byte("open until the first team roster is pinned"), 0o600)
}

// Admins lists the admins of the pinned roster (for notifications).
func (s *Store) Admins() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	if s.roster != nil {
		for _, e := range s.roster.Entries {
			if e.Role == "admin" {
				out = append(out, e.User)
			}
		}
	}
	return out
}

// Open loads the pinned roster for a hub, if any.
func Open(stateDir, hubOrigin string) (*Store, error) {
	u, err := url.Parse(hubOrigin)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("bad hub origin %q", hubOrigin)
	}
	s := &Store{path: filepath.Join(stateDir, "roster.json"), origin: strings.TrimRight(hubOrigin, "/"), rpID: u.Hostname()}
	if _, err := os.Stat(filepath.Join(stateDir, firstUseMarker)); err == nil {
		s.firstUse = true
	}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var sr hub.SignedRoster
	if err := json.Unmarshal(data, &sr); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", s.path, err)
	}
	var r hub.Roster
	if err := json.Unmarshal(sr.Roster, &r); err != nil || r.Hub != s.origin {
		return nil, fmt.Errorf("%s does not belong to %s", s.path, s.origin)
	}
	s.signed, s.roster = &sr, &r
	return s, nil
}

// Version is the pinned roster version (0: none yet).
func (s *Store) Version() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.roster == nil {
		return 0
	}
	return s.roster.Version
}

// Accept pins a roster. The first one is trusted on first use if an admin
// listed in it signed it; later ones only when an admin of the pinned
// roster signed them, with a key from the pinned roster. It reports whether
// the pinned roster changed.
func (s *Store) Accept(sr hub.SignedRoster) (bool, error) {
	var r hub.Roster
	if err := json.Unmarshal(sr.Roster, &r); err != nil {
		return false, errors.New("roster: not JSON")
	}
	if r.Hub != s.origin {
		return false, fmt.Errorf("roster is for %s, not %s", r.Hub, s.origin)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	authority := &r // trust on first use: the roster vouches for its own admin
	if s.roster == nil && !s.firstUse {
		return false, errors.New("no pinned team roster on this machine: run `owlid login` again to pin it")
	}
	if s.roster != nil {
		if r.Version <= s.roster.Version {
			return false, nil
		}
		authority = s.roster
	}
	signer, cred, ok := find(authority, sr.Assertion.CredentialID)
	if !ok || signer.User != sr.Signer || signer.Role != "admin" {
		return false, errors.New("roster: not signed by an admin of the trusted roster")
	}
	if err := s.verify(cred, hub.RosterChallenge(sr.Roster), sr.Assertion); err != nil {
		return false, fmt.Errorf("roster signature: %w", err)
	}
	data, _ := json.MarshalIndent(sr, "", "  ")
	if err := os.WriteFile(s.path, data, 0o600); err != nil {
		return false, err
	}
	s.signed, s.roster = &sr, &r
	if s.firstUse {
		s.firstUse = false
		_ = os.Remove(filepath.Join(filepath.Dir(s.path), firstUseMarker))
	}
	return true, nil
}

// VerifyApproval checks a hub approval against the approver's own passkey:
// the assertion must be over this request, this action and this content,
// from a credential the pinned roster gives to dec.By, who must be allowed
// to approve (and, for routed requests, not be the requester).
func (s *Store) VerifyApproval(dec hub.Decision, req approval.Request, requester string) error {
	s.mu.Lock()
	roster := s.roster
	s.mu.Unlock()
	if roster == nil {
		return errors.New("no trusted team roster yet; an admin must sign it on the hub")
	}
	if dec.Via != hub.ViaPasskey || len(dec.Evidence) == 0 {
		return errors.New("this approval needs the approver's passkey")
	}
	var ev hub.Evidence
	if err := json.Unmarshal(dec.Evidence, &ev); err != nil {
		return errors.New("unreadable passkey evidence")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(ev.Nonce)
	if err != nil {
		return errors.New("bad nonce")
	}
	who, cred, ok := find(roster, ev.Assertion.CredentialID)
	if !ok || !strings.EqualFold(who.User, dec.By) {
		return fmt.Errorf("the passkey does not belong to %s in the trusted roster", dec.By)
	}
	switch {
	case len(req.Hit.Approvers) == 0 && !strings.EqualFold(who.User, requester):
		return errors.New("only the device owner can approve this request")
	case len(req.Hit.Approvers) > 0 && strings.EqualFold(who.User, requester):
		return errors.New("a requester cannot approve their own request")
	case len(req.Hit.Approvers) > 0 && !hub.CanApproveEntry(who, req.Hit.Approvers):
		return fmt.Errorf("%s may not approve requests for %s", who.User, strings.Join(req.Hit.Approvers, " or "))
	}
	action := map[bool]string{true: "approve", false: "deny"}[dec.Approved]
	return s.verify(cred, hub.ApprovalChallenge(req.ID, action, hub.ActionDigest(req), nonce), ev.Assertion)
}

// VerifyBundle checks that an admin of the pinned roster signed exactly
// these bundle bytes with their passkey.
func (s *Store) VerifyBundle(signed []byte, signer string, a *hub.Assertion) error {
	return s.verifyAdmin(hub.BundleChallenge(signed), signed, signer, a)
}

// VerifyProfile checks that an admin of the pinned roster signed exactly
// these team-profile bytes (a separate challenge: a knowledge signature can
// never pass as a policy).
func (s *Store) VerifyProfile(signed []byte, signer string, a *hub.Assertion) error {
	return s.verifyAdmin(hub.ProfileChallenge(signed), signed, signer, a)
}

func (s *Store) verifyAdmin(challenge, signed []byte, signer string, a *hub.Assertion) error {
	s.mu.Lock()
	roster := s.roster
	s.mu.Unlock()
	switch {
	case roster == nil:
		return errors.New("no trusted team roster yet")
	case a == nil || len(signed) == 0:
		return errors.New("not signed")
	}
	who, cred, ok := find(roster, a.CredentialID)
	if !ok || !strings.EqualFold(who.User, signer) || who.Role != "admin" {
		return fmt.Errorf("not signed by an admin of the trusted roster (%s)", signer)
	}
	return s.verify(cred, challenge, *a)
}

// Role is a person's role in the pinned roster, or "" when unknown.
func (s *Store) Role(user string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.roster == nil {
		return ""
	}
	for _, e := range s.roster.Entries {
		if strings.EqualFold(e.User, user) {
			return e.Role
		}
	}
	return ""
}

// Origin is the hub origin the roster and signatures are bound to.
func (s *Store) Origin() string { return s.origin }

func find(r *hub.Roster, credID string) (hub.RosterEntry, hub.RosterCred, bool) {
	for _, e := range r.Entries {
		for _, c := range e.Credentials {
			if c.ID == credID {
				return e, c, true
			}
		}
	}
	return hub.RosterEntry{}, hub.RosterCred{}, false
}

// verify checks a WebAuthn assertion: type, challenge, origin, relying
// party, user presence and verification, and the signature.
func (s *Store) verify(cred hub.RosterCred, challenge []byte, a hub.Assertion) error {
	dec := base64.RawURLEncoding.DecodeString
	cdj, err1 := dec(a.ClientDataJSON)
	ad, err2 := dec(a.AuthenticatorData)
	sig, err3 := dec(a.Signature)
	cose, err4 := base64.StdEncoding.DecodeString(cred.PublicKey)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return errors.New("malformed assertion")
	}
	var cd struct {
		Type, Challenge, Origin string
	}
	if json.Unmarshal(cdj, &cd) != nil || cd.Type != "webauthn.get" {
		return errors.New("not an assertion")
	}
	if cd.Challenge != base64.RawURLEncoding.EncodeToString(challenge) {
		return errors.New("the assertion is for something else")
	}
	if cd.Origin != s.origin {
		return errors.New("the assertion was made on another site")
	}
	rp := sha256.Sum256([]byte(s.rpID))
	if len(ad) < 37 || !bytes.Equal(ad[:32], rp[:]) {
		return errors.New("the assertion is for another relying party")
	}
	if ad[32]&0x01 == 0 || ad[32]&0x04 == 0 {
		return errors.New("the approver was not verified (no biometric or PIN)")
	}
	key, err := webauthncose.ParsePublicKey(cose)
	if err != nil {
		return errors.New("unusable public key in roster")
	}
	ch := sha256.Sum256(cdj)
	ok, err := webauthncose.VerifySignature(key, append(append([]byte{}, ad...), ch[:]...), sig)
	if err != nil || !ok {
		return errors.New("bad passkey signature")
	}
	return nil
}
