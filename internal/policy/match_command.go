package policy

import (
	"path"
	"slices"
	"strings"
)

// matches tests a command matcher. Arguments that are not exactly known
// (computed at run time, or wildcards the shell expands) cannot be checked,
// so for restrictive rules (escalate, deny) such an argument counts as a
// possible match when it could take a matching value: "git push $FLAGS"
// escalates like "--force", while "find $HOME/x -iname y" does not look
// like "-exec" because a path cannot start with "-". Allow rules only ever
// match exactly known arguments.
func (cm *CommandMatch) matches(c *Command, d Decision) bool {
	if !slices.ContainsFunc(cm.Program, func(p string) bool { return globFold(p, c.Program) }) {
		return false
	}
	restrictive := d != Allow
	args := optionValues(c.Program, c.Args)
	if len(cm.Subcommand) > 0 && !subcommandMatches(c.Program, args, cm.Subcommand, restrictive) {
		return false
	}
	if len(cm.FlagsAny) > 0 {
		flags := flagNames(args)
		hit := slices.ContainsFunc(cm.FlagsAny, func(f string) bool { return slices.Contains(flags, f) })
		if !hit && (!restrictive || !slices.ContainsFunc(args, mayBeFlag)) {
			return false
		}
	}
	if len(cm.ArgsAny) > 0 {
		hit := slices.ContainsFunc(args, func(a Arg) bool {
			return slices.ContainsFunc(cm.ArgsAny, func(p string) bool { return argMatches(a, p, restrictive) })
		})
		if !hit {
			return false
		}
	}
	if len(cm.PidNamesAny) > 0 && !pidNamesMatch(c.Args, cm.PidNamesAny, restrictive) {
		return false
	}
	return true
}

// pidNamesMatch looks up the programs behind a command's process numbers.
func pidNamesMatch(args []Arg, globs []string, restrictive bool) bool {
	for _, a := range args {
		if !a.exact() || a.Value == "" || !isPID(a.Value) {
			continue
		}
		name, ok := processName(a.Value)
		switch {
		case !ok:
			if restrictive {
				return true // cannot tell which program it is
			}
		case name != "" && slices.ContainsFunc(globs, func(g string) bool { return globFold(g, name) }):
			return true
		}
	}
	return false
}

func isPID(v string) bool {
	if len(v) == 0 || len(v) > 10 {
		return false
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return false
		}
	}
	return v != "0"
}

// Options that come before a subcommand and take the next argument as
// their value, so "git -C dir status" has the subcommand "status".
var globalValueFlags = map[string]map[string]bool{
	"git":     flagSet("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"),
	"kubectl": flagSet("-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-s", "--server", "--token", "--as"),
	"helm":    flagSet("-n", "--namespace", "--kube-context", "--kubeconfig"),
	"docker":  flagSet("-H", "--host", "--context", "-c", "--config", "-l", "--log-level"),
	"podman":  flagSet("--connection", "-c", "--url", "--root"),
	"npm":     flagSet("--prefix", "-w", "--workspace"),
	"pnpm":    flagSet("-C", "--dir", "--filter", "-F"),
	"yarn":    flagSet("--cwd"),
	// Agent CLIs: "claude -p --resume $ID ..." has no subcommand ($ID is
	// the session, not a possible "mcp").
	"claude": flagSet("-r", "--resume", "--session-id", "--model", "--fallback-model", "--output-format", "--input-format",
		"--append-system-prompt", "--system-prompt", "--permission-mode", "--allowedTools", "--allowed-tools", "--disallowedTools",
		"--disallowed-tools", "--add-dir", "--settings", "--mcp-config", "--max-turns", "--agents", "--effort", "--setting-sources"),
	"codex":  flagSet("-m", "--model", "-c", "--config", "-p", "--profile", "-C", "--cd", "-s", "--sandbox", "-a", "--ask-for-approval", "-i", "--image"),
	"gemini": flagSet("-m", "--model", "-p", "--prompt", "-r", "--resume", "--include-directories", "--approval-mode"),
}

// subcommandMatches tests the first non-flag argument against subs.
func subcommandMatches(prog string, args []Arg, subs []string, restrictive bool) bool {
	valueFlags := globalValueFlags[prog]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a.exact() {
			v := a.Value
			switch {
			case valueFlags[v]:
				i++
			case strings.HasPrefix(v, "-"), prog == "cargo" && strings.HasPrefix(v, "+"):
			default:
				return slices.Contains(subs, v)
			}
			continue
		}
		if !restrictive {
			return false
		}
		if slices.ContainsFunc(subs, func(s string) bool { return argMatches(a, s, true) }) {
			return true
		}
		if !mayBeFlag(a) {
			return false // this is the subcommand, and it cannot be one of subs
		}
	}
	return false
}

// mayBeFlag reports whether an argument that is not exactly known could
// turn out to be a flag.
func mayBeFlag(a Arg) bool {
	switch {
	case a.exact():
		return false
	case a.Literal: // a wildcard: it may expand to a file named "-rf"
		return a.Pattern != "" && strings.ContainsRune("-*?[", rune(a.Pattern[0]))
	default:
		return !a.NotFlag
	}
}

// argMatches tests one argument against an args_any or subcommand pattern.
// Arguments are case-sensitive ("-C" is not "-c") and are not paths, so "*"
// also matches "/" ("+*" matches "+refs/heads/main").
func argMatches(a Arg, pattern string, restrictive bool) bool {
	if a.exact() {
		return argGlob(pattern, a.Value)
	}
	if !restrictive || (a.NotFlag && strings.HasPrefix(pattern, "-")) {
		return false
	}
	return segMeet(noSlash(a.Pattern), noSlash(pattern), true)
}

func argGlob(pattern, s string) bool {
	ok, err := path.Match(noSlash(pattern), noSlash(s))
	return err == nil && ok
}

// noSlash hides "/" from path.Match, whose "*" stops at a slash.
func noSlash(s string) string { return strings.ReplaceAll(s, "/", "\x00") }

// flagNames expands "-rf" to [r f] and "--force-with-lease=x" to
// [force-with-lease]. Arguments after "--" are not flags.
func flagNames(args []Arg) []string {
	var out []string
	for _, a := range args {
		v := a.Value
		switch {
		case !a.exact() || len(v) < 2 || v[0] != '-':
			continue
		case v == "--":
			return out
		case strings.HasPrefix(v, "--"):
			name, _, _ := strings.Cut(v[2:], "=")
			out = append(out, name)
		default:
			for _, ch := range v[1:] {
				out = append(out, string(ch))
			}
		}
	}
	return out
}

// globFold matches program names, ignoring case (Windows).
func globFold(pattern, s string) bool {
	ok, err := path.Match(strings.ToLower(pattern), strings.ToLower(s))
	return err == nil && ok
}

// optionValues marks the values of global options ("dir" in "git -C dir")
// as non-flags: whatever they expand to, they are not options themselves.
func optionValues(prog string, args []Arg) []Arg {
	valueFlags := globalValueFlags[prog]
	if valueFlags == nil {
		return args
	}
	out := slices.Clone(args)
	for i := 0; i+1 < len(out); i++ {
		a := out[i]
		if !a.exact() || !strings.HasPrefix(a.Value, "-") {
			break // the subcommand
		}
		if valueFlags[a.Value] {
			out[i+1].NotFlag = true
			i++
		}
	}
	return out
}
