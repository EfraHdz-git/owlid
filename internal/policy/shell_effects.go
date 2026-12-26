package policy

import (
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// redirects records a statement's redirection targets as a pseudo-command,
// so path rules see them; output redirects are also write targets.
func (a *analyzer) redirects(st *syntax.Stmt) {
	c := Command{Text: printNode(st), RedirectOnly: true}
	for _, r := range st.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrIn, syntax.RdrInOut, syntax.RdrClob,
			syntax.AppClob, syntax.RdrAll, syntax.RdrAllClob, syntax.AppAll, syntax.AppAllClob:
			if r.Word == nil {
				continue
			}
			args, err := a.sc.words([]*syntax.Word{r.Word})
			if err != nil {
				a.out = append(a.out, opaque(c.Text, err.Error()))
				continue
			}
			for _, arg := range args {
				a.addPath(&c, arg)
				if r.Op != syntax.RdrIn {
					a.writes(&c, arg)
				}
			}
		}
	}
	if len(c.Paths) > 0 || len(c.Globs) > 0 || c.WritesUnknown {
		a.out = append(a.out, c)
	}
}

// effects records what a command writes and which trees it reads
// recursively. Unknown programs record nothing: rules decide on them.
func (a *analyzer) effects(c *Command, prog string, args []Arg) {
	pos := positional(args)
	flags := flagNames(args)
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return slices.Contains(flags, n) })
	}
	switch prog {
	case "tee":
		a.writes(c, pos...)
	case "cp", "mv", "install", "ln":
		if t, ok := optionValue(args, "-t", "--target-directory"); ok {
			a.writes(c, t)
		} else if len(pos) >= 2 {
			a.writes(c, pos[len(pos)-1])
		}
		if prog == "cp" && has("r", "R", "a", "recursive", "archive") && len(pos) >= 2 {
			a.reads(c, pos[:len(pos)-1]...)
		}
	case "mkdir", "touch", "rm", "rmdir", "truncate", "shred", "unlink":
		a.writes(c, pos...)
	case "chmod", "chown", "chgrp":
		if len(pos) > 1 {
			a.writes(c, pos[1:]...)
		}
	case "sed", "perl":
		if has("i", "in-place") && len(pos) > 1 {
			a.writes(c, pos[1:]...)
		}
	case "dd":
		for _, x := range args {
			if x.exact() && strings.HasPrefix(x.Value, "of=") {
				a.writes(c, Arg{Value: x.Value[3:], Literal: true, Pattern: x.Value[3:], NotFlag: true})
			}
		}
	case "curl":
		if o, ok := optionValue(args, "-o", "--output"); ok {
			a.writes(c, o)
		}
	case "wget":
		if o, ok := optionValue(args, "-O", "--output-document"); ok {
			a.writes(c, o)
		}
	case "grep", "egrep", "fgrep":
		if has("r", "R", "recursive", "dereference-recursive") || directoriesRecurse(args) {
			a.reads(c, searchRoots(args, pos, "-e", "-f", "--regexp", "--file")...)
			c.ReadOnly, c.ReadSkip = grepFilters(args)
		}
	case "rg", "ag":
		// Both skip hidden and ignored files (such as a .env) unless told not to.
		if has("hidden", "no-ignore", "unrestricted", "u", "all-hidden", "skip-vcs-ignores") {
			a.reads(c, searchRoots(args, pos, "-e", "-f", "--regexp", "--file")...)
		}
	case "zip":
		if has("r", "recurse-paths") && len(pos) > 1 {
			a.reads(c, pos[1:]...)
		}
	case "rsync":
		if has("r", "a", "recursive", "archive") && len(pos) >= 2 {
			a.reads(c, pos[:len(pos)-1]...)
		}
	case "tar":
		if src := tarSources(args, pos); src != nil { // nil: not creating an archive
			a.reads(c, src...)
		}
	}
}

// grepFilters returns grep's --include and --exclude patterns. An include
// that is not known text means any file may be read (no include filter);
// an unknown exclude is dropped (it may exclude nothing).
func grepFilters(args []Arg) (only, skip []string) {
	unknownInclude := false
	for i := 0; i < len(args); i++ {
		x := args[i]
		for _, f := range []string{"--include", "--exclude"} {
			var val Arg
			switch {
			case x.Literal && strings.HasPrefix(x.Value, f+"="):
				val = Arg{Value: strings.TrimPrefix(x.Value, f+"="), Literal: true}
			case x.exact() && x.Value == f && i+1 < len(args):
				i++
				val = args[i]
			case !x.Literal && strings.HasPrefix(x.Pattern, f+"="):
				val = Arg{}
			default:
				continue
			}
			switch {
			case f == "--include" && val.Literal && val.Value != "":
				only = append(only, val.Value)
			case f == "--include":
				unknownInclude = true
			case val.Literal && val.Value != "":
				skip = append(skip, val.Value)
			}
		}
	}
	if unknownInclude {
		only = nil
	}
	return only, skip
}

// writes records write targets; a target computed at run time is unknown.
func (a *analyzer) writes(c *Command, xs ...Arg) {
	for _, x := range xs {
		if x.exact() && x.Value != "" {
			c.Writes = append(c.Writes, a.sc.rebase(x.Value))
		} else if !x.exact() {
			c.WritesUnknown = true
		}
	}
}

// reads records recursive read roots; with none, the root is ".".
func (a *analyzer) reads(c *Command, xs ...Arg) {
	if len(xs) == 0 {
		xs = []Arg{{Value: ".", Literal: true, Pattern: ".", NotFlag: true}}
	}
	for _, x := range xs {
		switch {
		case x.exact():
			c.ReadRoots = append(c.ReadRoots, a.sc.rebase(x.Value))
		case x.Literal && x.Glob:
			c.ReadGlobs = append(c.ReadGlobs, a.sc.rebase(x.Value)) // known text, expanded by the shell
		default:
			c.ReadsUnknown = true
		}
	}
}

// positional returns the arguments that are not flags. Everything after
// "--" is positional.
func positional(args []Arg) []Arg {
	var out []Arg
	for i, x := range args {
		if x.exact() && x.Value == "--" {
			return append(out, args[i+1:]...)
		}
		if x.exact() && strings.HasPrefix(x.Value, "-") && x.Value != "-" {
			continue
		}
		if !x.exact() && !x.NotFlag {
			continue // may be a flag
		}
		out = append(out, x)
	}
	return out
}

// optionValue returns the value of an option given as "-o v", "--opt v" or
// "--opt=v".
func optionValue(args []Arg, names ...string) (Arg, bool) {
	for i, x := range args {
		if !x.exact() {
			continue
		}
		for _, n := range names {
			if x.Value == n && i+1 < len(args) {
				return args[i+1], true
			}
			if strings.HasPrefix(n, "--") && strings.HasPrefix(x.Value, n+"=") {
				v := x.Value[len(n)+1:]
				return Arg{Value: v, Literal: true, Pattern: v, NotFlag: true}, true
			}
		}
	}
	return Arg{}, false
}

// searchRoots drops the search pattern (the first positional argument,
// unless the pattern came from an option such as -e) and returns the paths.
func searchRoots(args, pos []Arg, patternOpts ...string) []Arg {
	if len(pos) == 0 {
		return nil
	}
	for _, o := range patternOpts {
		if _, ok := optionValue(args, o); ok {
			return pos
		}
	}
	return pos[1:]
}

func directoriesRecurse(args []Arg) bool {
	if v, ok := optionValue(args, "-d", "--directories"); ok {
		return v.exact() && v.Value == "recurse"
	}
	return false
}

// tarSources returns what "tar" archives in create mode ("tar czf out.tgz
// dir", "tar -c -f out.tar dir", "tar --create ..."); nothing otherwise.
func tarSources(args, pos []Arg) []Arg {
	create, archiveInPos := false, false
	if len(args) > 0 && args[0].exact() && !strings.HasPrefix(args[0].Value, "-") && isLetters(args[0].Value) {
		create = strings.Contains(args[0].Value, "c")
		archiveInPos = strings.Contains(args[0].Value, "f")
		pos = pos[1:] // the bundled option word
	}
	flags := flagNames(args)
	if slices.Contains(flags, "c") || slices.Contains(flags, "create") {
		create = true
		archiveInPos = archiveInPos || slices.Contains(flags, "f")
	}
	if !create {
		return nil
	}
	if _, ok := optionValue(args, "--file"); !ok && archiveInPos && len(pos) > 0 {
		pos = pos[1:] // the archive name
	}
	if len(pos) == 0 {
		return []Arg{{Value: ".", Literal: true, Pattern: ".", NotFlag: true}}
	}
	return pos
}

func isLetters(s string) bool {
	for _, r := range s {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return s != ""
}

// stdinProgram is an interpreter reading its program from standard input.
// The program cannot be analyzed, but when it is a heredoc or here-string
// its text is known, and the paths it names are kept so that path rules
// (secrets, Owlid's own settings) still apply to the opaque command.
func (a *analyzer) stdinProgram(cmd Command, prog string) Command {
	c := opaque(cmd.Text, prog+" reads its program from standard input")
	if a.cur != nil {
		for _, r := range a.cur.Redirs {
			if r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
				a.codePaths(&c, wordText(r.Hdoc))
			} else if r.Op == syntax.WordHdoc && r.Word != nil {
				// A here-string is one word: use its value, not its quoted source.
				if args, err := a.sc.words([]*syntax.Word{r.Word}); err == nil {
					for _, x := range args {
						a.codePaths(&c, x.Value)
					}
				}
			}
		}
	}
	return c
}

// codePaths adds the path-like string literals of a program's source to
// the command, so `open(os.path.expanduser("~/.codex/hooks.json"), "w")`
// is checked like any argument naming that file.
func (a *analyzer) codePaths(c *Command, code string) {
	for _, m := range codeLiteral.FindAllStringSubmatch(code, 64) {
		lit := m[1] + m[2]
		if strings.ContainsAny(lit, `/\`) || strings.HasPrefix(lit, ".") || strings.HasPrefix(lit, "~") {
			a.addPath(c, Arg{Value: lit, Literal: true, Pattern: lit, NotFlag: true})
		}
	}
}

var codeLiteral = regexp.MustCompile(`'([^'\n]{1,300})'|"([^"\n]{1,300})"`)

// wordText is the raw source text of a word (a heredoc body).
func wordText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	return printNode(w)
}

// writablePathEntry returns the first PATH entry, before the inherited
// value, that points somewhere an agent can write: a relative directory
// (".", "bin", "./node_modules/.bin") or a temp directory.
func writablePathEntry(value string) string {
	for _, entry := range strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == ';' }) {
		e := strings.Trim(entry, `"'`)
		lower := strings.ToLower(strings.ReplaceAll(e, `\`, "/"))
		switch {
		case e == "":
			continue
		case strings.Contains(e, "*"):
			return "" // the inherited $PATH: entries after it cannot shadow system commands
		case len(e) == 1 && isLetters(lower):
			continue // a drive letter split off "C:/..." by the ':' separator
		case strings.HasPrefix(lower, "/tmp") || strings.HasPrefix(lower, "/var/tmp") || strings.Contains(lower, "/appdata/local/temp"):
			return e
		case strings.HasPrefix(lower, "/") || strings.HasPrefix(lower, "~"):
			continue // an absolute directory outside temp
		default:
			return e // relative: resolved against wherever the agent runs
		}
	}
	return ""
}
