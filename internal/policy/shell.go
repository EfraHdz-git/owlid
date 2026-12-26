package policy

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Command is one simple command found in a shell string, after unwrapping
// transparent wrappers (env, timeout, xargs, ...) and nested shells (bash -c).
type Command struct {
	Text    string // source text, for display
	Program string // base name of argv[0], without .exe
	Args    []Arg  // argv[1:]
	Paths   []string
	// Globs are paths known only in part before the command runs: shell
	// wildcards, or values computed at run time (written as "*").
	Globs []PathGlob
	// Writes are the paths the command creates, changes or deletes (output
	// redirects, tee, cp/mv destinations, mkdir, rm, dd of=, ...).
	// WritesUnknown marks a write target computed at run time.
	Writes        []string
	WritesUnknown bool
	// ReadRoots are directory trees the command reads recursively (grep -r,
	// cp -r, tar c, ...). ReadsUnknown marks a root computed at run time.
	ReadRoots    []string
	ReadsUnknown bool
	// ReadGlobs are read roots written with wildcards but no run-time
	// parts ("internal/*.go"): checked by expanding them on disk.
	ReadGlobs []string
	// ReadOnly and ReadSkip narrow a recursive read to files whose base
	// name matches one of ReadOnly (when set) and none of ReadSkip: grep's
	// --include and --exclude. Unknown filters are left out (read all).
	ReadOnly []string
	ReadSkip []string
	// RedirectOnly marks a pseudo-command that carries only a statement's
	// redirection targets (for example the "/dev/sda" in "ls > /dev/sda").
	RedirectOnly bool
	// Opaque explains why the command cannot be analyzed statically. Opaque
	// commands always escalate.
	Opaque string
	// Credentials are files the command only authenticates with (ssh -i
	// key). Rules that match a program (secrets.shell_read: "cat", "scp")
	// ignore them; plain path rules (secrets.shell_use) still see them.
	Credentials []string
}

// PathGlob is a path pattern an argument may expand to at run time.
type PathGlob struct {
	Pattern string
	// MatchesDot is true when a wildcard at the start of a name may match a
	// leading dot (a run-time value, or bash's dotglob option).
	MatchesDot bool
	// Static is true when every part is known text and only the wildcards
	// are left for the shell: what it expands to can be read from disk now.
	Static bool
}

// Arg is one argument after brace expansion, known-variable substitution and
// word splitting.
type Arg struct {
	Value   string // the text when Literal
	Literal bool   // every part is known before run time
	// Glob marks unquoted wildcards: the shell may replace the word with
	// matching file names, so Value is a pattern, not the final argument.
	Glob bool
	// Pattern is Value with every run-time part written as "*".
	Pattern string
	// NotFlag is true when the argument cannot start with "-": its first
	// character is known, or it starts with a path-like expansion ($HOME/).
	NotFlag bool
	// Unknown is true when some part is computed at run time.
	Unknown bool
}

// exact reports whether the argument's final value is known.
func (a Arg) exact() bool { return a.Literal && !a.Glob }

const maxShellDepth = 4

// AnalyzeShell splits a shell string into every simple command it would run,
// including commands inside pipelines, lists, subshells, functions, command
// substitutions, eval and nested "sh -c" strings.
func AnalyzeShell(src string) []Command {
	return analyze(src, 0, nil)
}

type analyzer struct {
	depth int
	sc    *scope
	feeds map[*syntax.Stmt]*syntax.Stmt // xargs statement -> the statement piped into it
	cur   *syntax.Stmt
	stack []cwdFrame
	out   []Command
}

// cwdFrame restores the directory tracked by cd when a subshell, command
// substitution or function body ends.
type cwdFrame struct {
	node   syntax.Node
	scoped bool
	cwd    string
}

func analyze(src string, depth int, parent *scope) []Command {
	if depth > maxShellDepth {
		return []Command{opaque(src, "shell nesting is too deep to analyze")}
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		return []Command{opaque(src, "cannot parse shell: "+err.Error())}
	}
	a := &analyzer{depth: depth, sc: newScope(file, parent), feeds: pipeFeeds(file)}
	syntax.Walk(file, a.visit)
	return a.out
}

func (a *analyzer) visit(n syntax.Node) bool {
	if n == nil {
		top := a.stack[len(a.stack)-1]
		a.stack = a.stack[:len(a.stack)-1]
		if top.scoped {
			a.sc.cwd = top.cwd
		}
		return true
	}
	switch n.(type) {
	case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst: // a cd inside never leaks out
		a.stack = append(a.stack, cwdFrame{node: n, scoped: true, cwd: a.sc.cwd})
	default:
		a.stack = append(a.stack, cwdFrame{node: n})
	}
	st, ok := n.(*syntax.Stmt)
	if !ok {
		return true
	}
	a.cur = st
	a.redirects(st)
	switch cmd := st.Cmd.(type) {
	case *syntax.CallExpr:
		a.assigns(cmd.Assigns, printNode(cmd))
		if len(cmd.Args) > 0 {
			a.call(cmd)
		}
	case *syntax.DeclClause:
		a.assigns(cmd.Args, printNode(cmd))
	}
	a.sc.after(st)
	return true
}

// call analyzes one simple command. Inside a for loop over plain words it
// is analyzed once per iteration, with the loop variables' values (cd is
// not followed this way: one directory per iteration cannot be tracked).
func (a *analyzer) call(call *syntax.CallExpr) {
	var node syntax.Node = call
	if a.cur != nil {
		node = a.cur // redirect targets too
	}
	if names := a.sc.loopRefs(node); len(names) > 0 && a.sc.loopCur == nil && !changesDir(call) {
		combos, ok := a.sc.loopCombos(names)
		if !ok {
			a.out = append(a.out, opaque(printNode(call), "a loop too large to analyze"))
			return
		}
		for _, cur := range combos {
			a.sc.loopCur = cur
			a.callOnce(call)
		}
		a.sc.loopCur = nil
		return
	}
	a.callOnce(call)
}

func changesDir(call *syntax.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	switch call.Args[0].Lit() {
	case "cd", "pushd", "popd":
		return true
	}
	return false
}

func (a *analyzer) callOnce(call *syntax.CallExpr) {
	text := printNode(call)
	args, err := a.sc.words(call.Args)
	if err != nil {
		a.out = append(a.out, opaque(text, err.Error()))
		return
	}
	if len(args) == 0 {
		return // every word expanded to nothing
	}
	a.out = append(a.out, a.expand(text, args)...)
	if args[0].exact() {
		switch args[0].Value {
		case "cd", "pushd":
			a.sc.chdir(args[1:])
		case "unset":
			a.sc.unset(args[1:])
		}
	}
}

// Wrappers whose real work is the command they run.
var transparentWrappers = map[string]map[string]bool{
	"env":     flagSet("-u", "--unset", "-C", "--chdir"),
	"nohup":   flagSet(),
	"time":    flagSet("-f", "-o"),
	"nice":    flagSet("-n"),
	"timeout": flagSet("-s", "--signal", "-k", "--kill-after"),
	"command": flagSet(),
	"exec":    flagSet("-a"),
	"xargs":   flagSet("-n", "-I", "-L", "-P", "-d", "-s", "-E", "-a"),
	"stdbuf":  flagSet("-i", "-o", "-e"),
}

// Wrappers that matter on their own (privilege) and also run a command.
var privilegeWrappers = map[string]map[string]bool{
	"sudo": flagSet("-u", "-g", "-p", "-C", "-D", "-U", "-r", "-t", "-T", "-h"),
	"doas": flagSet("-u", "-C"),
}

var posixShells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true}

func (a *analyzer) expand(text string, args []Arg) []Command {
	if !args[0].exact() {
		return []Command{opaque(text, "the command name is computed at run time")}
	}
	prog := programName(args[0].Value)
	cmd := a.newCommand(text, prog, args[1:])

	if out, ok := a.special(cmd, prog, args[1:]); ok {
		return out
	}
	if flags, ok := transparentWrappers[prog]; ok {
		return a.unwrap(cmd, args[1:], flags, prog, false)
	}
	if prog == "owlid" && len(args) > 1 && args[1].exact() && args[1].Value == "run" {
		// `owlid run -- git push` is judged as `git push` (its own check
		// applies the same policy again at launch).
		return a.unwrap(cmd, args[2:], flagSet(), "owlid run", false)
	}
	if flags, ok := privilegeWrappers[prog]; ok {
		return a.unwrap(cmd, args[1:], flags, prog, true)
	}
	switch {
	case posixShells[prog]:
		return a.expandShell(cmd, args[1:])
	case prog == "eval":
		src, ok := joinLiteral(args[1:])
		if !ok {
			return []Command{opaque(text, "eval of a value computed at run time")}
		}
		return analyze(src, a.depth+1, a.sc)
	case prog == "pwsh" || prog == "powershell":
		if out, ok := powerShellFromBash(text, args[1:], a.depth); ok {
			return out
		}
	}
	return []Command{cmd}
}

func (a *analyzer) unwrap(cmd Command, rest []Arg, valueFlags map[string]bool, prog string, keepWrapper bool) []Command {
	if prog == "env" {
		if reason := envArgsRisk(rest); reason != "" {
			return []Command{opaque(cmd.Text, reason)}
		}
	}
	inner, ok := skipWrapperArgs(prog, rest, valueFlags)
	if !ok {
		return []Command{opaque(cmd.Text, prog+" options cannot be analyzed statically")}
	}
	if prog == "xargs" {
		inner = append(inner, a.xargsInput()...)
	}
	if len(inner) == 0 {
		return []Command{cmd} // bare wrapper, e.g. "env" printing the environment
	}
	out := a.expand(joinText(inner), inner)
	if keepWrapper {
		wrapper := cmd
		wrapper.Args, wrapper.Paths, wrapper.Globs = nil, nil, nil
		out = append([]Command{wrapper}, out...)
	}
	return out
}

func skipWrapperArgs(prog string, args []Arg, valueFlags map[string]bool) ([]Arg, bool) {
	positional := 0
	if prog == "timeout" {
		positional = 1 // the duration
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !a.Literal {
			if positional > 0 {
				positional--
				continue
			}
			return args[i:], true
		}
		switch {
		case a.Value == "--":
			return args[i+1:], true
		case prog == "env" && (strings.HasPrefix(a.Value, "-S") || strings.HasPrefix(a.Value, "--split-string")):
			return nil, false
		case strings.HasPrefix(a.Value, "-") && a.Value != "-":
			if valueFlags[a.Value] {
				i++
			}
		case prog == "env" && strings.Contains(a.Value, "="):
			// NAME=value assignment
		case positional > 0:
			positional--
		default:
			return args[i:], true
		}
	}
	return nil, true
}

func (a *analyzer) expandShell(cmd Command, args []Arg) []Command {
	for i, x := range args {
		if !x.exact() || !isShortFlagCluster(x.Value) || !strings.Contains(x.Value, "c") {
			continue
		}
		if i+1 >= len(args) {
			return []Command{opaque(cmd.Text, "shell -c without a command")}
		}
		script := args[i+1]
		if !script.Literal {
			return []Command{opaque(cmd.Text, "shell -c with a command computed at run time")}
		}
		return analyze(script.Value, a.depth+1, a.sc)
	}
	for _, x := range args {
		if !x.Literal || !strings.HasPrefix(x.Value, "-") {
			return []Command{cmd} // runs a script file; rules decide on the shell program
		}
	}
	return []Command{opaque(cmd.Text, "shell reads its script from standard input")}
}

func (a *analyzer) newCommand(text, prog string, args []Arg) Command {
	c := Command{Text: text, Program: prog, Args: args}
	skip, creds := credentialArgs(prog, args)
	for _, p := range creds {
		c.Credentials = append(c.Credentials, a.sc.rebase(p))
	}
	for i, x := range args {
		if !skip[i] {
			a.addPath(&c, x)
		}
	}
	a.effects(&c, prog, args)
	return c
}

// addPath records an argument as a path the command may touch. Flags count
// only for their "=value" part. A pattern with no literal character ("*",
// "$X") names nothing in particular and is skipped, unless dotglob is on.
// webURL reports whether an argument is a URL that names no local file
// ("https://host/path"). file:// URLs do name local files: they are
// returned as the path they point to.
func webURL(v string) (path string, web bool) {
	i := strings.Index(v, "://")
	if i <= 0 || strings.ContainsAny(v[:i], "/\\ ") {
		return v, false
	}
	for _, r := range v[:i] {
		if !schemeChar(r) {
			return v, false
		}
	}
	if strings.EqualFold(v[:i], "file") {
		rest := v[i+3:]
		if j := strings.IndexByte(rest, '/'); j > 0 && !strings.HasPrefix(rest, "/") {
			rest = rest[j:] // file://host/path
		}
		return rest, false
	}
	return "", true
}

func schemeChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '.' || r == '-'
}

func (a *analyzer) addPath(c *Command, x Arg) {
	if p, web := webURL(x.Pattern); web {
		return // a web address, not a file on this machine
	} else if p != x.Pattern {
		x.Pattern, x.Value = p, strings.TrimPrefix(x.Value, x.Pattern[:len(x.Pattern)-len(p)])
	}
	if x.exact() {
		v := x.Value
		if strings.HasPrefix(v, "-") {
			_, v, _ = strings.Cut(v, "=")
		}
		if v != "" {
			c.Paths = append(c.Paths, a.sc.rebase(v))
		}
		return
	}
	p := x.Pattern
	if strings.HasPrefix(p, "-") {
		_, p, _ = strings.Cut(p, "=")
	}
	if p == "" || (!hasLiteral(p) && !a.sc.dotglob) {
		return
	}
	c.Globs = append(c.Globs, PathGlob{Pattern: a.sc.rebase(p), MatchesDot: x.Unknown || a.sc.dotglob, Static: x.Literal && x.Glob})
}

func opaque(text, reason string) Command {
	return Command{Text: text, Opaque: reason}
}

func programName(v string) string {
	base := path.Base(strings.ReplaceAll(v, `\`, "/"))
	if len(base) > 4 && strings.EqualFold(base[len(base)-4:], ".exe") {
		base = base[:len(base)-4]
	}
	return base
}

func isShortFlagCluster(v string) bool {
	return len(v) > 1 && v[0] == '-' && v[1] != '-'
}

func joinLiteral(args []Arg) (string, bool) {
	parts := make([]string, len(args))
	for i, a := range args {
		if !a.Literal {
			return "", false
		}
		parts[i] = a.Value
	}
	return strings.Join(parts, " "), true
}

func joinText(args []Arg) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = a.Value
		if !a.Literal {
			parts[i] = "$?"
		}
	}
	return strings.Join(parts, " ")
}

func printNode(n syntax.Node) string {
	var b strings.Builder
	if err := syntax.NewPrinter(syntax.SingleLine(true)).Print(&b, n); err != nil {
		return ""
	}
	return strings.TrimSpace(b.String())
}

func flagSet(flags ...string) map[string]bool {
	m := make(map[string]bool, len(flags))
	for _, f := range flags {
		m[f] = true
	}
	return m
}
