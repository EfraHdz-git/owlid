package hubclient

import (
	"encoding/base64"
	"errors"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows the device token is sealed with DPAPI for the current user:
// hub.json then holds "dpapi:<base64>", useless when the file is copied to
// another machine or account (a backup, a synced folder). Programs running
// as the same user can still unseal it, as with any per-user secret; agents'
// own tools are kept away from it by policy (owlid.credentials).

const sealedPrefix = "dpapi:"

var tokenEntropy = []byte("owlid-device-token/v1")

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func sealToken(token string) (string, error) {
	if token == "" || strings.HasPrefix(token, sealedPrefix) {
		return token, nil
	}
	var out windows.DataBlob
	if err := windows.CryptProtectData(blob([]byte(token)), nil, blob(tokenEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", err
	}
	defer func() { _, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) }()
	sealed := unsafe.Slice(out.Data, out.Size)
	return sealedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func unsealToken(stored string) (string, error) {
	if !strings.HasPrefix(stored, sealedPrefix) {
		return stored, nil // written before sealing: used as is, sealed on the next save
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, sealedPrefix))
	if err != nil || len(raw) == 0 {
		return "", errors.New("the sealed device token is damaged")
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blob(raw), nil, blob(tokenEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", errors.New("the device token was sealed for another user or machine: run `owlid login` again")
	}
	defer func() { _, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) }()
	return string(unsafe.Slice(out.Data, out.Size)), nil
}
