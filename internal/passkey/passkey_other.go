//go:build !windows

package passkey

import "errors"

// Sign is available on Windows for now (macOS and Linux need a FIDO
// library built with cgo); sign the roster in the console meanwhile.
func Sign(rpID, origin string, challenge []byte, allowIDs []string) (Assertion, error) {
	return Assertion{}, errors.New("signing with the OS passkey from the terminal is available on Windows for now; sign the roster in the console")
}
