package policy

import (
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// Loops whose bodies derive values from the loop variable:
//
//	for r in "feat/x:pit-v2" "cgs/m1:teams-m1"; do ref=${r%%:*}; name=${r#*:}; ...
//
// Items may be quoted, and an assignment in the loop body whose value is
// built only from text, the loop variable and other known values, with no
// operator but the prefix and suffix cuts (#, ##, %, %%), is computed per
// iteration. Anything else (command substitution, ${!x}, ${x:=y},
// replacements, a name also assigned elsewhere) stays a run-time value.

// cutParam returns the variable of a plain ${x} or of ${x#p}, ${x##p},
// ${x%p}, ${x%%p} whose pattern is plain text.
func cutParam(p *syntax.ParamExp) (string, bool) {
	if name, ok := simpleParam(p); ok {
		return name, true
	}
	if p.Param == nil || p.Excl || p.Length || p.Width || p.Index != nil || p.Slice != nil || p.Repl != nil ||
		p.Names != 0 || p.NestedParam != nil || len(p.Modifiers) > 0 || p.Exp == nil || !validName(p.Param.Value) {
		return "", false
	}
	switch p.Exp.Op {
	case syntax.RemSmallPrefix, syntax.RemLargePrefix, syntax.RemSmallSuffix, syntax.RemLargeSuffix:
	default:
		return "", false
	}
	if p.Exp.Word != nil {
		if names, ok := evaluable(p.Exp.Word); !ok || len(names) > 0 {
			return "", false
		}
	}
	return p.Param.Value, true
}

// evaluable reports whether a word is only text and plain or cut
// parameters, and which variables it uses.
func evaluable(w *syntax.Word) (names []string, ok bool) {
	if w == nil {
		return nil, true
	}
	add := func(p *syntax.ParamExp) bool {
		name, ok := cutParam(p)
		if ok && !containsStr(names, name) {
			names = append(names, name)
		}
		return ok
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.ParamExp:
			if !add(p) {
				return nil, false
			}
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				switch q := q.(type) {
				case *syntax.Lit:
				case *syntax.ParamExp:
					if !add(q) {
						return nil, false
					}
				default:
					return nil, false
				}
			}
		default:
			return nil, false
		}
	}
	return names, true
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// loopItems returns a for loop's items as text when each is plain text,
// quoted or not, with no unquoted wildcard, and there are few enough.
func loopItems(items []*syntax.Word) ([]string, bool) {
	if len(items) == 0 || len(items) > maxLoopValues {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, w := range items {
		if names, ok := evaluable(w); !ok || len(names) > 0 {
			return nil, false
		}
		for _, part := range w.Parts {
			if lit, ok := part.(*syntax.Lit); ok && strings.ContainsAny(lit.Value, "*?[{}~") {
				return nil, false
			}
		}
		v, err := expand.Literal(&expand.Config{}, w)
		if err != nil {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

// evalWord computes a word from known values (the current loop iteration
// first). ok is false when a variable it uses is not known.
func (s *scope) evalWord(w *syntax.Word, depth int) (string, bool) {
	names, ok := evaluable(w)
	if !ok || depth > 4 {
		return "", false
	}
	vals := map[string]string{}
	for _, n := range names {
		v, known := s.lookupDepth(n, depth+1)
		if !known {
			return "", false
		}
		vals[n] = v
	}
	out, err := expand.Literal(&expand.Config{Env: expand.FuncEnviron(func(n string) string { return vals[n] })}, w)
	return out, err == nil
}
