// Package desktop shows native notifications on the developer's machine:
// a Windows toast, a macOS notification, or notify-send on Linux. The title
// and text are passed as environment variables, never spliced into a
// script, so agent-influenced text cannot inject commands.
package desktop

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"unicode/utf16"
)

// Disabled turns notifications off (tests, and OWLID_NO_DESKTOP=1).
var Disabled = os.Getenv("OWLID_NO_DESKTOP") != ""

// Sent records notifications instead of showing them when set (tests).
var Sent func(title, text string)

//go:embed owlid.png
var icon []byte

// windowsToast uses the WinRT toast API from Windows PowerShell. It first
// registers the "Owlid.Owlid" app identity for this user (name and icon,
// under HKCU, no installer or admin rights), so toasts show as Owlid.
const windowsToast = `$ErrorActionPreference = 'Stop'
$k = 'HKCU:\Software\Classes\AppUserModelId\Owlid.Owlid'
if (-not (Test-Path $k)) { New-Item -Path $k -Force > $null }
New-ItemProperty -Path $k -Name DisplayName -Value 'Owlid' -PropertyType String -Force > $null
if ($env:OWLID_TOAST_ICON) { New-ItemProperty -Path $k -Name IconUri -Value $env:OWLID_TOAST_ICON -PropertyType String -Force > $null }
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
function esc($s) { [Security.SecurityElement]::Escape([string]$s) }
$open = '<toast>'
if ($env:OWLID_TOAST_URL) { $open = '<toast activationType="protocol" launch="' + (esc $env:OWLID_TOAST_URL) + '">' }
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($open + '<visual><binding template="ToastGeneric"><text>' + (esc $env:OWLID_TOAST_TITLE) + '</text><text>' + (esc $env:OWLID_TOAST_TEXT) + '</text></binding></visual></toast>')
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Owlid.Owlid').Show([Windows.UI.Notifications.ToastNotification]::new($xml))`

func encodePS(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, r := range u {
		b[2*i], b[2*i+1] = byte(r), byte(r>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// iconPath writes the Owlid icon where Windows can read it ("" on failure).
func iconPath() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	dir, err := os.UserCacheDir() // %LOCALAPPDATA%
	if err != nil {
		return ""
	}
	// The name carries the content hash: Windows caches a toast icon by
	// path, so a new icon needs a new path to show up.
	sum := sha256.Sum256(icon)
	p := filepath.Join(dir, "Owlid", "owlid-"+hex.EncodeToString(sum[:4])+".png")
	if st, err := os.Stat(p); err == nil && st.Size() == int64(len(icon)) {
		return p
	}
	if os.MkdirAll(filepath.Dir(p), 0o700) != nil || os.WriteFile(p, icon, 0o600) != nil {
		return ""
	}
	return p
}

// Notify shows a notification; clicking it opens url (Windows; "" for
// none). Errors (no desktop session, a headless server) are returned for
// logging and never block the caller for long.
func Notify(title, text, url string) error {
	if Sent != nil {
		Sent(title, text+" "+url)
		return nil
	}
	if Disabled || testing.Testing() { // tests never pop real notifications
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		// -EncodedCommand (UTF-16LE, base64): no command-line quoting rules apply.
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encodePS(windowsToast))
	case "darwin":
		cmd = exec.CommandContext(ctx, "osascript", "-e",
			`display notification (system attribute "OWLID_TOAST_TEXT") with title (system attribute "OWLID_TOAST_TITLE")`)
	case "linux":
		cmd = exec.CommandContext(ctx, "notify-send", "--app-name=Owlid", "--", title, text)
	default:
		return errors.New("desktop notifications are not supported on " + runtime.GOOS)
	}
	cmd.Env = append(os.Environ(), "OWLID_TOAST_TITLE="+title, "OWLID_TOAST_TEXT="+text, "OWLID_TOAST_ICON="+iconPath(), "OWLID_TOAST_URL="+url)
	if out, err := cmd.CombinedOutput(); err != nil {
		return errors.New(err.Error() + ": " + string(out))
	}
	return nil
}
