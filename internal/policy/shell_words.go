package policy

import (
	"errors"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

const maxBraceFields = 4096

var errBraces = errors.New("brace expansion is too large to analyze")

// words resolves words to arguments: brace expansion, known variables, word
// splitting of unquoted expansions, and wildcard detection.
func (s *scope) words(ws []*syntax.Word) ([]Arg, error) {
	var out []Arg
	for _, orig := range ws {
		// Split a copy: the walked tree must not gain BraceExp nodes, which
		// syntax.Walk does not accept.
		w := &syntax.Word{Parts: slices.Clone(orig.Parts)}
		if !syntax.SplitBraces(w) || !hasBraceExp(w) {
			out = append(out, s.fields(w.Parts, true)...)
			continue
		}
		n := 0
		for bw, err := range expand.BracesSeq(nil, w) {
			if n++; err != nil || n > maxBraceFields {
				return nil, errBraces
			}
			out = append(out, s.fields(bw.Parts, true)...)
		}
	}
	return out, nil
}

// loopRefs lists the loop variables (see scope.loops) a node uses.
func (s *scope) loopRefs(n syntax.Node) []string {
	if len(s.loops) == 0 || s.off || n == nil {
		return nil
	}
	var names []string
	var add func(name string, depth int)
	add = func(name string, depth int) {
		switch {
		case s.loops[name] != nil:
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		case s.derivedDeps[name] != nil && depth < 4:
			for _, d := range s.derivedDeps[name] {
				add(d, depth+1)
			}
		}
	}
	syntax.Walk(n, func(n syntax.Node) bool {
		if p, ok := n.(*syntax.ParamExp); ok {
			if name, ok := cutParam(p); ok {
				add(name, 0)
			}
		}
		return true
	})
	return names
}

// loopCombos lists every combination of the loop variables' values: one
// per iteration (or nested iterations) the command runs in.
func (s *scope) loopCombos(names []string) ([]map[string]string, bool) {
	total := 1
	for _, n := range names {
		if total *= len(s.loops[n]); total > maxLoopValues*maxLoopValues {
			return nil, false
		}
	}
	out := make([]map[string]string, 0, total)
	for i := 0; i < total; i++ {
		cur, k := map[string]string{}, i
		for _, n := range names {
			vals := s.loops[n]
			cur[n] = vals[k%len(vals)]
			k /= len(vals)
		}
		out = append(out, cur)
	}
	return out, true
}

func hasBraceExp(w *syntax.Word) bool {
	for _, p := range w.Parts {
		if _, ok := p.(*syntax.BraceExp); ok {
			return true
		}
	}
	return false
}

// assignValue resolves the value of NAME=value: no splitting, no wildcards.
func (s *scope) assignValue(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", true
	}
	f := s.fields(w.Parts, false)
	if len(f) != 1 {
		return "", len(f) == 0
	}
	return f[0].Value, f[0].Literal
}

// fieldBuilder accumulates the fields one word expands to.
type fieldBuilder struct {
	split   bool // unquoted expansions are split and may glob
	out     []Arg
	val     strings.Builder
	pat     strings.Builder
	started bool
	unknown bool
	glob    bool
	bracket bool
	decided bool // first character (or a path-like expansion) seen
	notFlag bool
}

func (s *scope) fields(parts []syntax.WordPart, split bool) []Arg {
	b := &fieldBuilder{split: split}
	for i, part := range parts {
		var next syntax.WordPart
		if i+1 < len(parts) {
			next = parts[i+1]
		}
		switch p := part.(type) {
		case *syntax.Lit:
			b.text(p.Value, !split, true)
		case *syntax.SglQuoted:
			v := p.Value
			if p.Dollar {
				v, _, _ = expand.Format(nil, v, nil)
				v, _, _ = strings.Cut(v, "\x00")
			}
			b.text(v, true, false)
		case *syntax.DblQuoted:
			b.started = true // "" is still an argument
			for j, q := range p.Parts {
				qn := syntax.WordPart(next)
				if j+1 < len(p.Parts) {
					qn = p.Parts[j+1]
				}
				switch q := q.(type) {
				case *syntax.Lit:
					b.text(q.Value, true, true)
				case *syntax.ParamExp:
					s.param(b, q, true, qn)
				default:
					b.runtime(false)
				}
			}
		case *syntax.ParamExp:
			s.param(b, p, !split, next)
		default: // command and process substitution, arithmetic, extglob
			b.runtime(false)
		}
	}
	b.flush()
	return b.out
}

// param substitutes a variable whose value is known, or records a run-time
// part. $HOME/, $PWD/, $TMPDIR/ and $USERPROFILE start a path, never a flag.
func (s *scope) param(b *fieldBuilder, p *syntax.ParamExp, quoted bool, next syntax.WordPart) {
	name, simple := simpleParam(p)
	if _, cut := cutParam(p); cut && !simple { // ${x#p} and friends on a known value
		if v, ok := s.evalWord(&syntax.Word{Parts: []syntax.WordPart{p}}, 0); ok {
			if quoted {
				b.text(v, true, false)
			} else {
				b.expansion(v)
			}
			return
		}
	}
	if simple {
		if v, ok := s.lookup(name); ok {
			if quoted {
				b.text(v, true, false)
			} else {
				b.expansion(v)
			}
			return
		}
	}
	slash := false
	if lit, ok := next.(*syntax.Lit); ok {
		slash = strings.HasPrefix(lit.Value, "/") || strings.HasPrefix(lit.Value, `\`)
	}
	pathLike := simple && (name == "USERPROFILE" ||
		(slash && (name == "HOME" || name == "PWD" || name == "TMPDIR" || name == "OLDPWD")))
	b.runtime(pathLike)
}

func simpleParam(p *syntax.ParamExp) (string, bool) {
	if p.Param == nil || p.Excl || p.Length || p.Width || p.Index != nil || p.Slice != nil || p.Repl != nil ||
		p.Exp != nil || p.Names != 0 || p.NestedParam != nil || len(p.Modifiers) > 0 {
		return "", false
	}
	return p.Param.Value, validName(p.Param.Value)
}

func validName(n string) bool {
	if n == "" || (n[0] >= '0' && n[0] <= '9') {
		return false
	}
	for _, c := range n {
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// text appends known characters. Unquoted wildcards make the field a glob;
// escapes processes backslashes.
func (b *fieldBuilder) text(s string, quoted, escapes bool) {
	b.started = true
	for i := 0; i < len(s); i++ {
		c := s[i]
		literal := quoted
		if escapes && c == '\\' && i+1 < len(s) {
			i++
			c, literal = s[i], true
		}
		if !literal {
			switch {
			case c == '*' || c == '?':
				b.glob = true
			case c == '[':
				b.bracket = true
			case c == ']' && b.bracket:
				b.glob = true
			}
		}
		b.char(c)
	}
}

func (b *fieldBuilder) char(c byte) {
	if !b.decided {
		b.decided, b.notFlag = true, c != '-'
	}
	b.val.WriteByte(c)
	b.pat.WriteByte(c)
}

// expansion appends an unquoted known value: split on blanks, then globbed.
func (b *fieldBuilder) expansion(v string) {
	if !b.split {
		b.text(v, true, false)
		return
	}
	if v != "" && strings.ContainsRune(" \t\n", rune(v[0])) {
		b.flush()
	}
	for i, f := range strings.Fields(v) {
		if i > 0 {
			b.flush()
		}
		b.text(f, false, false)
	}
	if v != "" && strings.ContainsRune(" \t\n", rune(v[len(v)-1])) {
		b.flush()
	}
}

// runtime records a part computed at run time.
func (b *fieldBuilder) runtime(pathLike bool) {
	b.started, b.unknown = true, true
	if !b.decided {
		b.decided, b.notFlag = true, pathLike
	}
	b.pat.WriteByte('*')
}

func (b *fieldBuilder) flush() {
	if b.started {
		a := Arg{Literal: !b.unknown, Glob: b.glob && b.split, Pattern: b.pat.String(), NotFlag: b.notFlag, Unknown: b.unknown}
		if a.Literal {
			a.Value = b.val.String()
		}
		b.out = append(b.out, a)
	}
	*b = fieldBuilder{split: b.split, out: b.out}
}

// hasLiteral reports whether a pattern names something specific: any
// character besides wildcards and separators ("./*" and "*/*" do not).
func hasLiteral(p string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(p, `\`, "/"), "/") {
		if seg == "." || seg == ".." {
			continue
		}
		if strings.Trim(seg, "*?[]") != "" {
			return true
		}
	}
	return false
}
