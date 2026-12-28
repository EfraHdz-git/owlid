//go:build !windows && !linux

package policy

// processName cannot look processes up here: every number stays unknown.
func processName(string) (string, bool) { return "", false }
