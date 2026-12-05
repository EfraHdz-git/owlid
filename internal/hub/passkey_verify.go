package hub

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// VerifyAssertion checks a WebAuthn assertion: type, challenge, origin,
// relying party, user presence and verification, and the signature. The
// device uses it on the hub's claims; the hub uses it for signatures made
// outside its pages (owlid admin sign).
func VerifyAssertion(origin, rpID string, cred RosterCred, challenge []byte, a Assertion) error {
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
	if cd.Origin != origin {
		return errors.New("the assertion was made on another site")
	}
	rp := sha256.Sum256([]byte(rpID))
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
