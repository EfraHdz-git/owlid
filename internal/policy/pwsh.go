package policy

import (
	"encoding/base64"
	"path"
	"regexp"
	"strings"
	"unicode/utf16"
)

// AnalyzePowerShell splits a PowerShell script into the commands it would
// run, translated into the vocabulary the policy already speaks (Program,
// Args, Paths, Writes, ReadRoots), so every rule applies without a
// PowerShell copy of it. Unanalyzable constructs become opaque.
func AnalyzePowerShell(src string) []Command { return analyzePS(src, 0, &psScope{}) }

type psScope struct {
	cwd  string            // relative location after literal Set-Location
	vars map[string]string // literal $name = "value" assignments, lower-case names
}

func analyzePS(src string, depth int, sc *psScope) []Command {
	if depth > maxShellDepth {
		return []Command{opaque(src, "PowerShell nesting is too deep to analyze")}
	}
	toks, err := psLex(src)
	if err != nil {
		return []Command{opaque(src, "cannot parse PowerShell: "+err.Error())}
	}
	p := &psAnalyzer{depth: depth, sc: sc}
	start := 0
	for i := 0; i <= len(toks); i++ {
		if i == len(toks) || (toks[i].kind == psOp && toks[i].text != "=" && toks[i].text != "+=") {
			p.pipedNext = i < len(toks) && toks[i].text == "|"
			p.command(toks[start:i])
			start = i + 1
		}
	}
	return p.out
}

type psAnalyzer struct {
	depth     int
	sc        *psScope
	out       []Command
	pipedNext bool // the current command's output feeds another command
}

var psKeywords = map[string]bool{
	"if": true, "elseif": true, "else": true, "foreach": true, "for": true, "while": true, "do": true,
	"until": true, "switch": true, "try": true, "catch": true, "finally": true, "function": true,
	"filter": true, "param": true, "begin": true, "process": true, "end": true, "return": true,
	"throw": true, "break": true, "continue": true, "exit": true, "trap": true, "in": true,
}

// command handles one pipeline element (or keyword statement).
func (p *psAnalyzer) command(toks []psToken) {
	if len(toks) == 0 {
		return
	}
	text := psText(toks)
	// Everything nested runs too: script blocks, (...), $(...), "$(...)".
	for _, t := range toks {
		switch {
		case t.kind == psGroup && t.group != 'h':
			p.out = append(p.out, analyzePS(t.inner, p.depth+1, p.sc)...)
		case t.kind == psWord && t.inner != "":
			for _, sub := range strings.Split(t.inner, ";") {
				p.out = append(p.out, analyzePS(sub, p.depth+1, p.sc)...)
			}
		}
	}
	first := toks[0]
	switch {
	case first.kind == psWord && psKeywords[strings.ToLower(first.value)] && !first.quoted:
		return // its blocks were analyzed above
	case len(toks) >= 2 && first.kind == psWord && strings.HasPrefix(first.text, "$") && toks[1].kind == psOp:
		p.assign(first, toks[2:], text)
		return
	case first.kind == psWord && strings.HasPrefix(first.text, "[") && strings.Contains(first.text, "]::"):
		p.out = append(p.out, p.dotnet(first, text))
		return
	case first.kind == psGroup || (first.kind == psWord && first.quoted):
		return // a bare expression or string; its contents were analyzed
	case first.kind == psWord && strings.HasPrefix(first.text, "$"):
		// An expression ($x.Method(), "$f in <pipeline>" in a foreach header).
		if len(toks) > 2 && toks[1].kind == psWord && strings.EqualFold(toks[1].value, "in") {
			p.command(toks[2:])
		}
		return
	case first.kind == psWord && (first.value == "&" || first.value == ".") && !first.quoted:
		if len(toks) < 2 || toks[1].kind == psGroup {
			return // & { script block }: analyzed above
		}
		if !toks[1].literal {
			p.out = append(p.out, opaque(text, "the call operator runs a command computed at run time"))
			return
		}
		toks = toks[1:]
	case first.kind != psWord:
		return
	}
	if !toks[0].literal {
		p.out = append(p.out, opaque(text, "the command name is computed at run time"))
		return
	}
	var args []psToken
	var redirs []psToken
	for i := 1; i < len(toks); i++ {
		switch toks[i].kind {
		case psRedir:
			if i+1 < len(toks) && toks[i+1].kind == psWord && !strings.Contains(toks[i].text, "&") {
				redirs = append(redirs, toks[i+1])
				i++
			}
		case psWord, psGroup:
			args = append(args, toks[i])
		}
	}
	c := p.translate(toks[0].value, args, text)
	for _, r := range redirs {
		if v := p.sc.value(r); v.exact() && strings.EqualFold(v.Value, "$null") {
			continue
		} else {
			p.addPath(&c, v)
			p.write(&c, v)
		}
	}
	p.out = append(p.out, c)
}

// assign records $name = literal and checks environment variables.
func (p *psAnalyzer) assign(name psToken, rhs []psToken, text string) {
	n := strings.ToLower(strings.TrimPrefix(name.text, "$"))
	if len(rhs) > 0 && strings.HasPrefix(rhs[0].text, "[") && strings.Contains(rhs[0].text, "]::") {
		p.command(rhs) // $sb = [scriptblock]::Create(...): the call runs
		delete(p.sc.vars, n)
		return
	}
	if len(rhs) > 0 && rhs[0].kind == psWord && !psIsCommandStart(rhs) {
		v := p.sc.value(rhs[0])
		if strings.HasPrefix(n, "env:") {
			envName := strings.ToUpper(n[4:])
			val := v.Value
			if !v.Literal {
				val = v.Pattern
			}
			if reason := envRisk(envName, strings.ReplaceAll(val, ";", ":"), v.Literal); reason != "" {
				p.out = append(p.out, opaque(text, reason))
			}
		} else if p.sc.vars != nil || v.Literal {
			if p.sc.vars == nil {
				p.sc.vars = map[string]string{}
			}
			if v.Literal && len(rhs) == 1 {
				p.sc.vars[n] = v.Value
			} else {
				delete(p.sc.vars, n)
			}
		}
		return
	}
	p.command(rhs) // $x = Get-Content .env: the right side runs
}

func psIsCommandStart(t []psToken) bool {
	return t[0].literal && !t[0].quoted && (strings.Contains(t[0].value, "-") || len(t) > 1) && !strings.HasPrefix(t[0].value, "$")
}

var dotnetWrite = regexp.MustCompile(`(?i)::(Write|Append|Delete|Copy|Move|Create|Replace|Set|Encrypt|Decrypt)`)

// dotnet handles [Type]::Method("arg", ...): the string arguments are paths.
func (p *psAnalyzer) dotnet(t psToken, text string) Command {
	c := Command{Text: text, Program: "dotnet-call"}
	for _, m := range codeLiteral.FindAllStringSubmatch(t.text, 16) {
		raw := m[1] + m[2]
		lit := p.sc.value(psToken{kind: psWord, value: raw, literal: !strings.Contains(raw, "$"), quoted: true})
		p.addPath(&c, lit)
		if dotnetWrite.MatchString(t.text) {
			p.write(&c, lit)
		}
	}
	if strings.Contains(strings.ToLower(t.text), "scriptblock]::create") || strings.Contains(strings.ToLower(t.text), "assembly]::load") {
		return opaque(text, ".NET call that compiles or loads code at run time")
	}
	return c
}

// value converts a token to an Arg, resolving literal variables.
func (sc *psScope) value(t psToken) Arg {
	if t.kind == psGroup {
		return Arg{Pattern: "*", Unknown: true}
	}
	if t.literal {
		return Arg{Value: t.value, Literal: true, Pattern: t.value, NotFlag: t.quoted || !strings.HasPrefix(t.value, "-")}
	}
	v := t.value
	for _, home := range []string{"$HOME", "$env:USERPROFILE", "$env:HOME", "${env:USERPROFILE}"} {
		if len(v) >= len(home) && strings.EqualFold(v[:len(home)], home) {
			v = "~" + v[len(home):]
		}
	}
	if strings.HasPrefix(v, "$") && sc.vars != nil {
		n := psVarLen(v)
		if val, ok := sc.vars[strings.ToLower(v[1:n])]; ok {
			v = val + v[n:]
		}
	}
	if !strings.Contains(v, "$") {
		return Arg{Value: v, Literal: true, Pattern: v, NotFlag: true}
	}
	pat := psVarPattern.ReplaceAllString(v, "*")
	// A PowerShell variable always binds as a value, never as a parameter
	// name (unlike a POSIX shell, where $FLAGS may expand to -rf). Only
	// splatting (@params) can supply parameters.
	return Arg{Value: v, Pattern: pat, Unknown: true, NotFlag: !strings.HasPrefix(v, "@")}
}

var psVarPattern = regexp.MustCompile(`\$(\{[^}]*\}|[A-Za-z0-9_:?]+|\(.*?\))`)

func (p *psAnalyzer) addPath(c *Command, x Arg) {
	if _, web := webURL(x.Pattern); web {
		return // a web address, not a file on this machine
	}
	if x.Literal && !x.Glob {
		if x.Value != "" {
			c.Paths = append(c.Paths, p.sc.rebase(x.Value))
		}
		return
	}
	if hasLiteral(x.Pattern) {
		c.Globs = append(c.Globs, PathGlob{Pattern: p.sc.rebase(x.Pattern), MatchesDot: true, Static: x.Literal && x.Glob})
	}
}

func (p *psAnalyzer) write(c *Command, x Arg) {
	if x.Literal && !x.Glob && x.Value != "" {
		c.Writes = append(c.Writes, p.sc.rebase(x.Value))
	} else {
		c.WritesUnknown = true
	}
}

func (p *psAnalyzer) read(c *Command, x Arg) {
	switch {
	case x.Literal && !x.Glob:
		c.ReadRoots = append(c.ReadRoots, p.sc.rebase(x.Value))
	case x.Literal:
		c.ReadGlobs = append(c.ReadGlobs, p.sc.rebase(x.Value))
	default:
		c.ReadsUnknown = true
	}
}

var psDrive = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]+:`)

// rebase normalizes separators, maps PowerShell drives (HKCU:, Env:, Cert:)
// outside the project, and applies a literal Set-Location.
func (sc *psScope) rebase(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	switch {
	case psDrive.MatchString(p):
		return "/" + p // a provider drive, never inside the project
	case p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':'):
		return p
	case sc.cwd != "":
		return path.Join(sc.cwd, p)
	}
	return p
}

// decodeEncodedCommand decodes powershell -EncodedCommand (base64 UTF-16LE).
func decodeEncodedCommand(b64 string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(u)), true
}

func psText(toks []psToken) string {
	parts := make([]string, len(toks))
	for i, t := range toks {
		parts[i] = t.text
	}
	return strings.Join(parts, " ")
}

// powerShellFromBash analyzes "pwsh -Command ..." and "powershell
// -EncodedCommand ..." run from a POSIX shell. ok is false for a script
// file or an interactive shell, which rules decide on as a program.
func powerShellFromBash(text string, args []Arg, depth int) ([]Command, bool) {
	for i, x := range args {
		if !x.exact() {
			continue
		}
		switch strings.ToLower(x.Value) {
		case "-command", "-c":
			parts := make([]string, 0, len(args)-i-1)
			for _, r := range args[i+1:] {
				if !r.Literal {
					return []Command{opaque(text, "PowerShell -Command with a value computed at run time")}, true
				}
				parts = append(parts, r.Value)
			}
			return analyzePS(strings.Join(parts, " "), depth+1, &psScope{}), true
		case "-encodedcommand", "-enc", "-e", "-ec":
			if i+1 < len(args) && args[i+1].exact() {
				if src, ok := decodeEncodedCommand(args[i+1].Value); ok {
					return analyzePS(src, depth+1, &psScope{}), true
				}
			}
			return []Command{opaque(text, "PowerShell -EncodedCommand that cannot be decoded")}, true
		}
	}
	return nil, false
}
