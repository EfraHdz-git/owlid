//go:build windows

package policy

import (
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// processName returns the executable name of a running process ("" when no
// such process runs). ok is false when the process list cannot be read.
func processName(pid string) (name string, ok bool) {
	n, err := strconv.ParseUint(pid, 10, 32)
	if err != nil {
		return "", true
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "", false
	}
	defer func() { _ = windows.CloseHandle(snap) }()
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == uint32(n) {
			return windows.UTF16ToString(e.ExeFile[:]), true
		}
	}
	return "", true
}
