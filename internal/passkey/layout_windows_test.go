package passkey

import (
	"testing"
	"unsafe"
)

// The structures must match webauthn.h on 64-bit Windows exactly.
func TestWindowsLayouts(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64-bit only")
	}
	cases := []struct {
		name      string
		got, want uintptr
	}{
		{"WEBAUTHN_CLIENT_DATA", unsafe.Sizeof(clientData{}), 24},
		{"WEBAUTHN_CREDENTIAL", unsafe.Sizeof(credential{}), 24},
		{"WEBAUTHN_CREDENTIALS", unsafe.Sizeof(credentials{}), 16},
		{"options v1", unsafe.Sizeof(getAssertionOptions{}), 56},
		{"options.Attachment offset", unsafe.Offsetof(getAssertionOptions{}.Attachment), 40},
		{"assertion.Cred offset", unsafe.Offsetof(assertion{}.Cred), 32},
		{"assertion.UserSize offset", unsafe.Offsetof(assertion{}.UserSize), 56},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: %d, want %d", c.name, c.got, c.want)
		}
	}
}
