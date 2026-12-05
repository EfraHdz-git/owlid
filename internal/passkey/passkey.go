// Package passkey signs WebAuthn challenges with the operating system's
// passkey API, outside any web page: the person sees the OS prompt
// (Windows Hello, a security key, or a phone), and the client data is built
// here, so a server cannot change what is being signed.
package passkey

import (
	"encoding/base64"
	"encoding/json"
)

// Assertion is a signed challenge, base64url fields as WebAuthn transports them.
type Assertion struct {
	CredentialID      string
	ClientDataJSON    string
	AuthenticatorData string
	Signature         string
}

// ClientData builds the client data JSON for a challenge at an origin.
func ClientData(origin string, challenge []byte) []byte {
	data, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin": origin, "crossOrigin": false})
	return data
}
