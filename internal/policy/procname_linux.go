//go:build linux

package policy

import (
	"errors"
	"io/fs"
	"os"
	"strings"
)

// processName returns the program name of a running process ("" when no
// such process runs). ok is false when /proc cannot be read.
func processName(pid string) (name string, ok bool) {
	data, err := os.ReadFile("/proc/" + pid + "/comm")
	if errors.Is(err, fs.ErrNotExist) {
		return "", true
	}
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(data)), true
}
