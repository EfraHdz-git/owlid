//go:build !windows

package hubclient

// On macOS and Linux the device token stays in hub.json, readable only by
// the user (0600 in a 0700 folder), like SSH keys. The OS keychain (macOS
// Keychain, Secret Service) is planned.

func sealToken(token string) (string, error) { return token, nil }

func unsealToken(stored string) (string, error) { return stored, nil }
