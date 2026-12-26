package policy

import (
	"maps"
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// scope tracks what is known about shell state while statements are walked
// in source order: variables assigned literal values earlier in the same
// script (simple constant propagation) and the directory set by cd.
//
// Propagation is deliberately narrow. Only plain assignments that are
// top-level statements are followed. A name assigned anywhere else (inside
// a function, loop, condition, subshell, or as an array) is never resolved,
// and constructs that can assign names invisibly (read, eval, source,
// arithmetic, IFS changes) turn propagation off for the whole script.
// Unresolved values stay run-time values and are treated conservatively.
type scope struct {
	vars     map[string]string
	assigned map[string]bool // names this script assigns anywhere
	poisoned map[string]bool // names assigned where the analyzer cannot follow
	off      bool            // propagation disabled for this script
	top      map[*syntax.Stmt]bool
	tracked  map[*syntax.Assign]bool
	cwd      string // directory from literal cd commands; "" = the call's cwd
	dotglob  bool   // "*" may match dot files
	// loops holds the values of variables set only by a for loop over plain
	// words ("for w in m1 t40 t42"); a word that uses one is checked once
	// per value, like brace expansion. loopCur is the value being checked.
	loops   map[string][]string
	loopCur map[string]string
	// derived are names a loop body assigns from the loop variable
	// (name=${r#*:}): computed per iteration (shell_loopvars.go).
	derived       map[string]*syntax.Word
	derivedDeps   map[string][]string
	derivedAssign map[*syntax.Assign]bool
}

// maxLoopValues bounds the values a loop variable is followed through.
const maxLoopValues = 16

// Builtins that assign variables in ways the analyzer does not follow.
var opaqueAssigners = map[string]bool{
	"read": true, "mapfile": true, "readarray": true, "getopts": true, "eval": true,
	"source": true, ".": true, "let": true,
}

func newScope(file *syntax.File, parent *scope) *scope {
	s := &scope{vars: map[string]string{}, assigned: map[string]bool{}, poisoned: map[string]bool{},
		top: map[*syntax.Stmt]bool{}, tracked: map[*syntax.Assign]bool{}, loops: map[string][]string{},
		derived: map[string]*syntax.Word{}, derivedDeps: map[string][]string{}, derivedAssign: map[*syntax.Assign]bool{}}
	loopSeen, assignCount := map[string]int{}, map[string]int{}
	if parent != nil {
		s.vars, s.cwd, s.dotglob, s.off = maps.Clone(parent.vars), parent.cwd, parent.dotglob, parent.off
	}
	for _, st := range file.Stmts {
		s.top[st] = true
		switch c := st.Cmd.(type) {
		case *syntax.CallExpr:
			if len(c.Args) == 0 {
				for _, as := range c.Assigns {
					s.tracked[as] = true
				}
			}
		case *syntax.DeclClause:
			if plainDecl(c) {
				for _, as := range c.Args {
					s.tracked[as] = true
				}
			}
		}
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.ForClause:
			s.loopBody(n)
		case *syntax.Assign:
			if n.Name == nil {
				return true
			}
			name := n.Name.Value
			s.assigned[name] = true
			assignCount[name]++
			if (!s.tracked[n] && !s.derivedAssign[n]) || n.Append || n.Index != nil || n.Array != nil {
				s.poisoned[name] = true
			}
			switch name {
			case "IFS":
				s.off = true
			case "GLOBIGNORE":
				s.dotglob = true
			}
		case *syntax.WordIter:
			name := n.Name.Value
			loopSeen[name]++
			if vals, ok := loopItems(n.Items); ok && loopSeen[name] == 1 {
				s.loops[name] = vals
			} else {
				s.poisoned[name] = true
			}
		case *syntax.ArithmExp, *syntax.ArithmCmd, *syntax.LetClause, *syntax.CStyleLoop:
			s.off = true
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			prog := n.Args[0].Lit()
			if opaqueAssigners[prog] || (prog == "printf" && strings.Contains(printNode(n), "-v")) {
				s.off = true
			}
			if prog == "shopt" && strings.Contains(printNode(n), "dotglob") {
				s.dotglob = true
			}
		}
		return true
	})
	for name := range s.poisoned {
		delete(s.vars, name)
	}
	for name := range s.loops {
		if s.poisoned[name] || s.assigned[name] || loopSeen[name] > 1 {
			delete(s.loops, name) // also set some other way: not followed
			s.poisoned[name] = true
		}
	}
	for name, deps := range s.derivedDeps {
		ok := assignCount[name] == 1 && !s.poisoned[name] && s.loops[name] == nil
		for _, d := range deps {
			ok = ok && (s.loops[d] != nil || s.derived[d] == nil)
		}
		if !ok {
			delete(s.derived, name)
			delete(s.derivedDeps, name)
			s.poisoned[name] = true
		}
	}
	return s
}

// loopBody records the assignments of a for loop's body that derive a
// value from its variable (and, with them, other known values).
func (s *scope) loopBody(fc *syntax.ForClause) {
	it, ok := fc.Loop.(*syntax.WordIter)
	if !ok {
		return
	}
	for _, st := range fc.Do {
		call, ok := st.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) != 0 {
			continue
		}
		for _, as := range call.Assigns {
			if as.Name == nil || as.Value == nil || as.Append || as.Index != nil || as.Array != nil || as.Naked {
				continue
			}
			names, ok := evaluable(as.Value)
			if !ok || !containsStr(names, it.Name.Value) {
				continue
			}
			s.derivedAssign[as] = true
			s.derived[as.Name.Value] = as.Value
			s.derivedDeps[as.Name.Value] = names
		}
	}
}

// plainDecl reports whether a declaration only sets plain variables
// (export, declare -x, readonly, local), not arrays, integers or namerefs.
func plainDecl(c *syntax.DeclClause) bool {
	for _, as := range c.Args {
		if as.Name != nil || as.Value == nil {
			continue
		}
		if f := as.Value.Lit(); f != "-x" && f != "-r" && f != "-g" && f != "-rx" && f != "-xr" {
			return false
		}
	}
	return true
}

// lookup returns a variable's value when it is known before run time.
// HOME and USERPROFILE resolve to "~", and PWD to ".", unless the script
// assigns them.
func (s *scope) lookup(name string) (string, bool) { return s.lookupDepth(name, 0) }

func (s *scope) lookupDepth(name string, depth int) (string, bool) {
	if s.off {
		return "", false
	}
	if v, ok := s.loopCur[name]; ok {
		return v, true
	}
	if w, ok := s.derived[name]; ok {
		if s.loopCur == nil {
			return "", false
		}
		return s.evalWord(w, depth)
	}
	if s.poisoned[name] {
		return "", false
	}
	if v, ok := s.vars[name]; ok {
		return v, true
	}
	if s.assigned[name] {
		return "", false
	}
	switch name {
	case "HOME", "USERPROFILE":
		return "~", true
	case "PWD":
		return ".", true
	}
	return "", false
}

// after records the effect of a finished top-level assignment statement.
func (s *scope) after(st *syntax.Stmt) {
	var list []*syntax.Assign
	switch c := st.Cmd.(type) {
	case *syntax.CallExpr:
		if len(c.Args) == 0 {
			list = c.Assigns
		}
	case *syntax.DeclClause:
		list = c.Args
	}
	for _, as := range list {
		if !s.tracked[as] || as.Name == nil || (as.Naked && as.Value == nil) {
			continue
		}
		name := as.Name.Value
		if v, ok := s.assignValue(as.Value); ok && !as.Naked && !s.poisoned[name] {
			s.vars[name] = v
		} else if !as.Naked {
			delete(s.vars, name)
		}
	}
}

func (s *scope) unset(args []Arg) {
	for _, a := range args {
		delete(s.vars, a.Value)
	}
}

// chdir follows "cd <literal>" so later relative paths resolve correctly.
// A target computed at run time resets tracking to the call's cwd.
func (s *scope) chdir(args []Arg) {
	for len(args) > 0 && args[0].exact() && strings.HasPrefix(args[0].Value, "-") && args[0].Value != "-" {
		args = args[1:]
	}
	switch {
	case len(args) == 0:
		s.cwd = "~"
	case !args[0].exact() || args[0].Value == "-":
		s.cwd = ""
	default:
		s.cwd = s.rebase(args[0].Value)
	}
}

// rebase makes a relative path relative to the tracked cd directory.
func (s *scope) rebase(p string) string {
	slashed := strings.ReplaceAll(p, `\`, "/")
	if s.cwd == "" || isAbs(slashed) || slashed == "~" || strings.HasPrefix(slashed, "~/") {
		return p
	}
	return path.Join(s.cwd, slashed)
}

// pipeFeeds maps each statement to the statement whose output it reads.
func pipeFeeds(file *syntax.File) map[*syntax.Stmt]*syntax.Stmt {
	feeds := map[*syntax.Stmt]*syntax.Stmt{}
	syntax.Walk(file, func(n syntax.Node) bool {
		if b, ok := n.(*syntax.BinaryCmd); ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll) {
			feeds[b.Y] = b.X
		}
		return true
	})
	return feeds
}

// xargsInput returns the arguments xargs appends from its input: the
// literal words of an "echo ... |" feeding it, or one run-time argument.
func (a *analyzer) xargsInput() []Arg {
	unknown := []Arg{{Pattern: "*", Unknown: true}}
	src := a.feeds[a.cur]
	if src == nil {
		return unknown
	}
	call, ok := src.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) < 2 {
		return unknown
	}
	args, err := a.sc.words(call.Args)
	if err != nil || len(args) == 0 || !args[0].exact() || (args[0].Value != "echo" && args[0].Value != "printf") {
		return unknown
	}
	var out []Arg
	for _, x := range args[1:] {
		if !x.Literal {
			return unknown
		}
		if x.Value == "-n" || x.Value == "-e" || x.Value == "-E" {
			continue
		}
		for _, f := range strings.Fields(strings.ReplaceAll(x.Value, `\n`, "\n")) {
			out = append(out, Arg{Value: f, Literal: true, Pattern: f, NotFlag: !strings.HasPrefix(f, "-")})
		}
	}
	return out
}
