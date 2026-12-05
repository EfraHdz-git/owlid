package hub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

// Signing the roster outside the hub's pages (owlid admin sign roster).
// In the console the passkey prompt runs in a page the hub serves, so a
// compromised hub could show one roster and have another signed. From the
// CLI, the admin's own machine fetches the draft, shows what changed
// against the roster it already trusts, and signs with the operating
// system's passkey API; the hub only receives the result and checks it.

func (s *Server) adminDevice(w http.ResponseWriter, r *http.Request) (*User, bool) {
	d := deviceOf(r)
	u, err := s.store.User(r.Context(), d.UserID)
	if err != nil || u.Role != "admin" {
		fail(w, http.StatusForbidden, "only an admin's machine can sign the team roster")
		return nil, false
	}
	return u, true
}

// deviceRosterDraft returns the exact bytes an admin would sign.
func (s *Server) deviceRosterDraft(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminDevice(w, r); !ok {
		return
	}
	draft, err := s.draftRoster(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	data, _ := json.Marshal(draft)
	writeJSON(w, map[string]any{"roster": base64.StdEncoding.EncodeToString(data), "version": draft.Version})
}

// deviceRosterSign stores a roster signed on the admin's own machine.
func (s *Server) deviceRosterSign(w http.ResponseWriter, r *http.Request) {
	u, ok := s.adminDevice(w, r)
	if !ok {
		return
	}
	var in struct {
		Roster    string    `json:"roster"`
		Assertion Assertion `json:"assertion"`
	}
	if decode(r, &in) != nil {
		fail(w, http.StatusBadRequest, "a signed roster is required")
		return
	}
	data, err := base64.StdEncoding.DecodeString(in.Roster)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad roster")
		return
	}
	if err := s.checkCLIRoster(r, u, data, in.Assertion); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	var signed Roster
	_ = json.Unmarshal(data, &signed)
	if err := s.store.saveRoster(r.Context(), signed.Version, &SignedRoster{Roster: data, Signer: u.Name, Assertion: in.Assertion}); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	s.log.Info("team roster signed from the CLI", "version", signed.Version, "by", u.Name, "people", len(signed.Entries))
	writeJSON(w, map[string]int{"version": signed.Version})
}

// checkCLIRoster accepts only the current draft, for this hub, signed by
// one of the admin's own passkeys.
func (s *Server) checkCLIRoster(r *http.Request, u *User, data []byte, a Assertion) error {
	var signed Roster
	if err := json.Unmarshal(data, &signed); err != nil {
		return errors.New("bad roster")
	}
	draft, err := s.draftRoster(r.Context())
	if err != nil {
		return err
	}
	if signed.Hub != s.cfg.URL || signed.Version != draft.Version || !sameEntries(signed, draft) {
		return errors.New("the roster changed while you were signing; run the command again")
	}
	var cred *RosterCred
	for _, c := range u.WebAuthnCredentials() {
		if id := base64.RawURLEncoding.EncodeToString(c.ID); id == a.CredentialID {
			cred = &RosterCred{ID: id, PublicKey: base64.StdEncoding.EncodeToString(c.PublicKey)}
		}
	}
	if cred == nil {
		return errors.New("that passkey is not one of yours")
	}
	host, _ := url.Parse(s.cfg.URL)
	return VerifyAssertion(s.cfg.URL, host.Hostname(), *cred, RosterChallenge(data), a)
}
