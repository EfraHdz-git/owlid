package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/EfraHdz-git/owlid/internal/adapter/copilot"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/posture"
)

// copilotHooks is Owlid's whole hook file for GitHub Copilot (CLI, VS Code
// agent mode and the Copilot app read ~/.copilot/hooks/*.json). Copilot
// runs "powershell" on Windows and "bash" elsewhere; timeoutSec must cover
// the daemon's hold, because a timeout runs the tool unsupervised.
func copilotHooks(exe string, timeout int, goos string) []byte {
	entry := map[string]any{"type": "command", "timeoutSec": timeout}
	if goos == "windows" {
		entry["powershell"] = hookCommand(string(event.AgentCopilot), exe, timeout, goos)
		entry["bash"] = fmt.Sprintf("%q hook %s --timeout %d", strings.ReplaceAll(exe, `\`, "/"), event.AgentCopilot, timeout)
	} else {
		entry["bash"] = hookCommand(string(event.AgentCopilot), exe, timeout, goos)
	}
	out, _ := json.MarshalIndent(map[string]any{
		"version": 1,
		"hooks":   map[string]any{copilot.HookEvent: []any{entry}},
	}, "", "  ")
	return append(out, '\n')
}

// installCopilot writes (or removes) Owlid's own hook file. Owlid owns the
// whole file, so other hook files in the folder are never touched.
func installCopilot(o *installOpts, goos string, install bool, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "owlid: %s: %v\n", o.settings, err)
		return ExitError
	}
	if !install {
		if o.dryRun {
			fmt.Fprintf(stdout, "would remove %s\n", o.settings)
			return ExitOK
		}
		if err := os.Remove(o.settings); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fail(err)
		}
		fmt.Fprintf(stdout, "removed %s\n", o.settings)
		return ExitOK
	}
	data := copilotHooks(o.exe, o.timeout, goos)
	if o.dryRun {
		fmt.Fprint(stdout, string(data))
		return ExitOK
	}
	if err := os.MkdirAll(filepath.Dir(o.settings), 0o700); err != nil {
		return fail(err)
	}
	if err := os.WriteFile(o.settings, data, 0o600); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "wrote %s\n", o.settings)
	fmt.Fprintln(stdout, "next: start a new Copilot session (CLI or VS Code agent mode); hooks load when a session starts")
	return ExitOK
}

// printCopilotManaged prints the machine-wide policy hook file. Policy hooks
// load first and keep running when a repository sets disableAllHooks.
func printCopilotManaged(o *installOpts, goos string, stdout io.Writer) {
	fmt.Fprintf(stdout, "# %s (administrators only%s; Copilot loads policy hooks first, and a repository's disableAllHooks cannot switch them off)\n%s\n",
		posture.CopilotPolicyFile[goos], map[bool]string{true: "; owned by root, not group or world writable", false: ""}[goos != "windows"],
		copilotHooks(o.exe, o.timeout, goos))
	fmt.Fprintln(stdout, "# Deploy it with your device management. See docs/deploy/enforce.md.")
}
