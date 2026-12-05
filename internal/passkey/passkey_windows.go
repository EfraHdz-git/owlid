package passkey

import (
	"encoding/base64"
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows WebAuthn API (webauthn.dll), the one browsers use. Structures
// follow webauthn.h; only version 1 of the options is used.

var (
	webauthnDLL       = windows.NewLazySystemDLL("webauthn.dll")
	procGetAssertion  = webauthnDLL.NewProc("WebAuthNAuthenticatorGetAssertion")
	procFreeAssertion = webauthnDLL.NewProc("WebAuthNFreeAssertion")
	user32            = windows.NewLazySystemDLL("user32.dll")
	procForeground    = user32.NewProc("GetForegroundWindow")
)

type clientData struct {
	Version  uint32
	Size     uint32
	Data     *byte
	HashAlgo *uint16
}

type credential struct {
	Version uint32
	Size    uint32
	ID      *byte
	Type    *uint16
}

type credentials struct {
	Count uint32
	Creds *credential
}

type extensions struct {
	Count uint32
	Exts  uintptr
}

type getAssertionOptions struct {
	Version     uint32
	TimeoutMS   uint32
	Credentials credentials
	Extensions  extensions
	Attachment  uint32
	UV          uint32
	Flags       uint32
}

type assertion struct {
	Version  uint32
	AuthSize uint32
	Auth     *byte
	SigSize  uint32
	Sig      *byte
	Cred     credential
	UserSize uint32
	User     *byte
}

const (
	uvRequired       = 1 // WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
	credentialV1     = 1
	clientDataV1     = 1
	getAssertionOpV1 = 1
)

// Sign asks the person's passkey for rpID to sign challenge at origin,
// limited to the given credential ids (base64url). It shows the Windows
// prompt and waits for the person.
func Sign(rpID, origin string, challenge []byte, allowIDs []string) (Assertion, error) {
	if err := procGetAssertion.Find(); err != nil {
		return Assertion{}, errors.New("this version of Windows has no passkey API (webauthn.dll)")
	}
	cdj := ClientData(origin, challenge)
	sha, _ := windows.UTF16PtrFromString("SHA-256")
	pubKey, _ := windows.UTF16PtrFromString("public-key")
	rp, _ := windows.UTF16PtrFromString(rpID)
	creds := make([]credential, 0, len(allowIDs))
	ids := make([][]byte, 0, len(allowIDs)) // keep the id bytes alive during the call
	for _, s := range allowIDs {
		id, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || len(id) == 0 {
			continue
		}
		ids = append(ids, id)
		creds = append(creds, credential{Version: credentialV1, Size: uint32(len(id)), ID: &ids[len(ids)-1][0], Type: pubKey})
	}
	if len(creds) == 0 {
		return Assertion{}, errors.New("none of your passkeys is in the trusted roster")
	}
	cd := clientData{Version: clientDataV1, Size: uint32(len(cdj)), Data: &cdj[0], HashAlgo: sha}
	opts := getAssertionOptions{Version: getAssertionOpV1, TimeoutMS: uint32((2 * time.Minute).Milliseconds()),
		Credentials: credentials{Count: uint32(len(creds)), Creds: &creds[0]}, UV: uvRequired}
	hwnd, _, _ := procForeground.Call()
	var out *assertion
	hr, _, _ := procGetAssertion.Call(hwnd, uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(&cd)),
		uintptr(unsafe.Pointer(&opts)), uintptr(unsafe.Pointer(&out)))
	if hr != 0 || out == nil {
		return Assertion{}, fmt.Errorf("the passkey did not sign (Windows error 0x%08x): cancelled, timed out, or no matching passkey", uint32(hr))
	}
	defer func() { _, _, _ = procFreeAssertion.Call(uintptr(unsafe.Pointer(out))) }()
	b64 := base64.RawURLEncoding.EncodeToString
	return Assertion{
		CredentialID:      b64(unsafe.Slice(out.Cred.ID, out.Cred.Size)),
		ClientDataJSON:    b64(cdj),
		AuthenticatorData: b64(unsafe.Slice(out.Auth, out.AuthSize)),
		Signature:         b64(unsafe.Slice(out.Sig, out.SigSize)),
	}, nil
}
