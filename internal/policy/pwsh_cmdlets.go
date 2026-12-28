package policy

import (
	"path"
	"strings"
)

// psAliases maps built-in aliases to cmdlets (PowerShell 5.1 and 7).
var psAliases = map[string]string{
	"ls": "get-childitem", "dir": "get-childitem", "gci": "get-childitem",
	"cat": "get-content", "gc": "get-content", "type": "get-content",
	"rm": "remove-item", "del": "remove-item", "erase": "remove-item", "rd": "remove-item", "ri": "remove-item", "rmdir": "remove-item",
	"cp": "copy-item", "copy": "copy-item", "cpi": "copy-item",
	"mv": "move-item", "move": "move-item", "mi": "move-item", "ren": "rename-item", "rni": "rename-item",
	"echo": "write-output", "write": "write-output",
	"iwr": "invoke-webrequest", "curl": "invoke-webrequest", "wget": "invoke-webrequest", "irm": "invoke-restmethod",
	"iex": "invoke-expression", "icm": "invoke-command",
	"sc": "set-content", "ac": "add-content", "clc": "clear-content", "ni": "new-item", "mkdir": "new-item", "md": "new-item",
	"start": "start-process", "saps": "start-process", "kill": "stop-process", "spps": "stop-process",
	"cd": "set-location", "sl": "set-location", "chdir": "set-location", "pushd": "push-location", "popd": "pop-location",
	"pwd": "get-location", "gl": "get-location", "sls": "select-string", "tee": "tee-object",
	"sp": "set-itemproperty", "si": "set-item", "gp": "get-itemproperty", "gi": "get-item",
	"%": "foreach-object", "?": "where-object", "foreach": "foreach-object", "where": "where-object",
	"select": "select-object", "sort": "sort-object", "measure": "measure-object", "ft": "format-table", "fl": "format-list",
	"ps": "get-process", "gps": "get-process", "sleep": "start-sleep", "cls": "clear-host", "clear": "clear-host",
	"etsn": "enter-pssession", "nsn": "new-pssession",
}

// psSpec describes how a cmdlet maps onto the policy vocabulary.
type psSpec struct {
	program  string            // the equivalent program the rules know
	switches []string          // parameters without values
	valued   []string          // parameters with a value
	readP    []string          // valued parameters naming paths that are read
	writeP   []string          // valued parameters naming write targets
	pos      string            // positional role: read, write, srcdest, pattern, uri, none
	flags    map[string]string // switch -> flag the equivalent program uses
}

var psSpecs = map[string]psSpec{
	"get-content": {program: "cat", switches: s("raw", "wait", "asbytestream", "force"),
		valued: s("totalcount", "tail", "head", "first", "last", "encoding", "delimiter", "readcount"), readP: s("path", "literalpath"), pos: "read"},
	"set-content":   {program: "tee", switches: s("force", "nonewline", "passthru"), valued: s("value", "encoding"), writeP: s("path", "literalpath"), pos: "write1"},
	"add-content":   {program: "tee", switches: s("force", "nonewline", "passthru"), valued: s("value", "encoding"), writeP: s("path", "literalpath"), pos: "write1"},
	"clear-content": {program: "tee", switches: s("force"), writeP: s("path", "literalpath"), pos: "write"},
	"out-file":      {program: "tee", switches: s("append", "force", "noclobber", "nonewline"), valued: s("encoding", "inputobject", "width"), writeP: s("filepath", "literalpath"), pos: "write1"},
	"tee-object":    {program: "tee", switches: s("append"), valued: s("variable", "inputobject"), writeP: s("filepath", "literalpath"), pos: "write1"},
	"remove-item": {program: "rm", switches: s("recurse", "force", "whatif", "confirm"), valued: s("include", "exclude", "filter"),
		writeP: s("path", "literalpath"), pos: "write", flags: map[string]string{"recurse": "-r", "force": "-f"}},
	"copy-item": {program: "cp", switches: s("recurse", "force", "container", "passthru"), valued: s("include", "exclude", "filter"),
		readP: s("path", "literalpath"), writeP: s("destination"), pos: "srcdest", flags: map[string]string{"recurse": "-r"}},
	"move-item": {program: "mv", switches: s("force", "passthru"), valued: s("include", "exclude", "filter"),
		readP: s("path", "literalpath"), writeP: s("destination"), pos: "srcdest"},
	"rename-item": {program: "mv", switches: s("force", "passthru"), valued: s("newname"), writeP: s("path", "literalpath"), pos: "write1"},
	"new-item":    {program: "touch", switches: s("force"), valued: s("itemtype", "value", "name", "target"), writeP: s("path"), pos: "write1"},
	"get-childitem": {program: "ls", switches: s("recurse", "force", "name", "directory", "file", "hidden"),
		valued: s("filter", "include", "exclude", "depth"), readP: s("path", "literalpath"), pos: "read"},
	"select-string": {program: "grep", switches: s("simplematch", "casesensitive", "allmatches", "list", "quiet", "notmatch", "raw"),
		valued: s("pattern", "include", "exclude", "context", "encoding"), readP: s("path", "literalpath"), pos: "pattern"},
	"invoke-webrequest": {program: "curl", switches: s("usebasicparsing", "usedefaultcredentials"),
		valued: s("uri", "method", "body", "headers", "contenttype", "credential", "timeoutsec"), readP: s("infile"), writeP: s("outfile"), pos: "none"},
	"invoke-restmethod": {program: "curl", switches: s("usebasicparsing", "usedefaultcredentials"),
		valued: s("uri", "method", "body", "headers", "contenttype", "credential", "timeoutsec"), readP: s("infile"), writeP: s("outfile"), pos: "none"},
	"stop-process":     {program: "kill", switches: s("force", "passthru"), valued: s("id", "name", "inputobject"), pos: "none"},
	"set-location":     {program: "cd", valued: s("path", "literalpath"), pos: "none"},
	"push-location":    {program: "cd", valued: s("path", "literalpath"), pos: "none"},
	"write-output":     {program: "echo", pos: "none"},
	"write-host":       {program: "echo", switches: s("nonewline"), valued: s("foregroundcolor", "backgroundcolor", "separator"), pos: "none"},
	"get-location":     {program: "pwd", pos: "none"},
	"test-path":        {program: "test", switches: s("isvalid"), valued: s("pathtype"), readP: s("path", "literalpath"), pos: "read"},
	"compress-archive": {program: "zip", switches: s("force", "update"), valued: s("compressionlevel"), readP: s("path", "literalpath"), writeP: s("destinationpath"), pos: "srcdest"},
	"expand-archive":   {program: "expand-archive", switches: s("force"), readP: s("path", "literalpath"), writeP: s("destinationpath"), pos: "srcdest"},
	"set-itemproperty": {program: "set-itemproperty", valued: s("name", "value", "type"), writeP: s("path", "literalpath"), pos: "write1"},
	"set-item":         {program: "set-item", switches: s("force"), valued: s("value"), writeP: s("path", "literalpath"), pos: "write1"},
}

func s(xs ...string) []string { return xs }

// translate builds the policy Command for one PowerShell command.
func (p *psAnalyzer) translate(name string, toks []psToken, text string) Command {
	lname := strings.ToLower(programName(name))
	if a, ok := psAliases[lname]; ok {
		lname = a
	}
	switch lname {
	case "invoke-expression":
		if len(toks) == 1 && toks[0].literal {
			cmds := analyzePS(toks[0].value, p.depth+1, p.sc)
			if len(cmds) > 0 {
				p.out = append(p.out, cmds[:len(cmds)-1]...)
				return cmds[len(cmds)-1]
			}
			return Command{Text: text, Program: "echo"}
		}
		return opaque(text, "Invoke-Expression runs a command string computed at run time")
	case "powershell", "pwsh":
		return p.nestedShell(toks, text)
	case "cmd":
		return opaque(text, "cmd.exe command strings are not analyzed")
	case "start-process":
		return p.startProcess(toks, text)
	case "invoke-command", "enter-pssession", "new-pssession":
		if lname != "invoke-command" || psHasParam(toks, "computername", "session", "hostname") {
			return Command{Text: text, Program: "ssh"} // remote execution: remote.access
		}
		return Command{Text: text, Program: lname}
	}
	spec, known := psSpecs[lname]
	if !known {
		return p.external(lname, name, toks, text)
	}
	c := Command{Text: text, Program: spec.program}
	sw, vals, pos := psParseArgs(toks, spec, p.sc)
	for _, f := range sw {
		if flag := spec.flags[f]; flag != "" {
			c.Args = append(c.Args, Arg{Value: flag, Literal: true, Pattern: flag})
		}
	}
	for _, n := range spec.readP {
		for _, v := range vals[n] {
			p.addPath(&c, v)
			if (spec.program == "cp" && contains(sw, "recurse")) || spec.program == "zip" {
				p.read(&c, v)
			}
		}
	}
	for _, n := range spec.writeP {
		for _, v := range vals[n] {
			p.addPath(&c, v)
			p.write(&c, v)
		}
	}
	p.positional(&c, spec, sw, pos)
	if lname == "stop-process" {
		// The process to stop is the command's target: -Name and -Id values
		// are what rules match (owlid.stop), and with none given the process
		// comes from the pipeline (Get-Process owlid | Stop-Process).
		targets := append(append(append([]Arg{}, vals["name"]...), vals["id"]...), vals["inputobject"]...)
		if len(targets) == 0 && len(pos) == 0 {
			targets = []Arg{{Pattern: "*", Unknown: true}}
		}
		c.Args = append(c.Args, targets...)
	}
	if lname == "get-childitem" && contains(sw, "recurse") && p.pipedNext {
		// gci -Recurse | Select-String: the pipeline reads every file in the tree.
		roots := append(append(vals["path"], vals["literalpath"]...), pos...)
		if len(roots) == 0 {
			roots = []Arg{{Value: ".", Literal: true, Pattern: ".", NotFlag: true}}
		}
		for _, r := range roots {
			p.read(&c, r)
		}
	}
	if spec.program == "cd" {
		p.chdir(vals, pos)
	}
	c.Args = append(c.Args, pos...)
	return c
}

func (p *psAnalyzer) positional(c *Command, spec psSpec, sw []string, pos []Arg) {
	switch spec.pos {
	case "read":
		for _, v := range pos {
			p.addPath(c, v)
		}
	case "write":
		for _, v := range pos {
			p.addPath(c, v)
			p.write(c, v)
		}
	case "write1":
		if len(pos) > 0 {
			p.addPath(c, pos[0])
			p.write(c, pos[0])
		}
	case "srcdest":
		for i, v := range pos {
			p.addPath(c, v)
			if i == len(pos)-1 && i > 0 {
				p.write(c, v)
			} else if (spec.program == "cp" && contains(sw, "recurse")) || spec.program == "zip" {
				p.read(c, v)
			}
		}
	case "pattern":
		if len(pos) > 1 {
			for _, v := range pos[1:] {
				p.addPath(c, v)
			}
		}
	}
}

func (p *psAnalyzer) chdir(vals map[string][]Arg, pos []Arg) {
	target := append(append(vals["path"], vals["literalpath"]...), pos...)
	if len(target) == 0 {
		return
	}
	if t := target[0]; t.Literal {
		p.sc.cwd = p.sc.rebase(t.Value)
		if strings.HasPrefix(t.Value, "/") || strings.HasPrefix(t.Value, "~") || (len(t.Value) > 1 && t.Value[1] == ':') {
			p.sc.cwd = path.Clean(strings.ReplaceAll(t.Value, `\`, "/"))
		}
	} else {
		p.sc.cwd = "" // unknown: later relative paths resolve as if unchanged
	}
}

// external is a program that is not a known cmdlet: git, npm, go, a script.
func (p *psAnalyzer) external(lname, name string, toks []psToken, text string) Command {
	c := Command{Text: text, Program: programName(name)}
	for _, t := range toks {
		v := p.sc.value(t)
		c.Args = append(c.Args, v)
		p.addPath(&c, v)
	}
	if strings.Contains(lname, "-") && !strings.Contains(name, "/") && !strings.Contains(name, `\`) {
		c.Program = lname // an unknown cmdlet: rules can name it (pwsh.read_only)
	}
	return c
}

func (p *psAnalyzer) nestedShell(toks []psToken, text string) Command {
	for i, t := range toks {
		if !t.literal || t.quoted || !strings.HasPrefix(t.value, "-") {
			continue
		}
		switch strings.ToLower(t.value) {
		case "-command", "-c":
			parts := make([]string, 0, len(toks)-i-1)
			for _, r := range toks[i+1:] {
				if !r.literal {
					return opaque(text, "PowerShell -Command with a value computed at run time")
				}
				parts = append(parts, r.value)
			}
			cmds := analyzePS(strings.Join(parts, " "), p.depth+1, p.sc)
			if len(cmds) == 0 {
				return Command{Text: text, Program: "echo"}
			}
			p.out = append(p.out, cmds[:len(cmds)-1]...)
			return cmds[len(cmds)-1]
		case "-encodedcommand", "-enc", "-e", "-ec":
			if i+1 < len(toks) && toks[i+1].literal {
				if src, ok := decodeEncodedCommand(toks[i+1].value); ok {
					cmds := analyzePS(src, p.depth+1, p.sc)
					if len(cmds) > 0 {
						p.out = append(p.out, cmds[:len(cmds)-1]...)
						return cmds[len(cmds)-1]
					}
				}
			}
			return opaque(text, "PowerShell -EncodedCommand that cannot be decoded")
		}
	}
	return Command{Text: text, Program: "pwsh"} // a script file or an interactive shell
}

func (p *psAnalyzer) startProcess(toks []psToken, text string) Command {
	spec := psSpec{valued: s("filepath", "argumentlist", "verb", "workingdirectory", "windowstyle", "redirectstandardoutput", "redirectstandarderror"),
		switches: s("wait", "passthru", "nonewwindow", "noprofile")}
	_, vals, pos := psParseArgs(toks, spec, p.sc)
	file := append(vals["filepath"], pos...)
	if len(file) == 0 || !file[0].Literal {
		return opaque(text, "Start-Process runs a program computed at run time")
	}
	args := vals["argumentlist"]
	if len(pos) > 1 {
		args = append(args, pos[1:]...)
	}
	line := file[0].Value
	for _, a := range args {
		if !a.Literal {
			return opaque(text, "Start-Process with arguments computed at run time")
		}
		line += " " + a.Value
	}
	cmds := analyzePS(line, p.depth+1, p.sc)
	if v := vals["verb"]; len(v) > 0 && strings.EqualFold(v[0].Value, "runas") {
		p.out = append(p.out, cmds...)
		return Command{Text: text, Program: "sudo"} // elevation: shell.privilege
	}
	if len(cmds) == 0 {
		return Command{Text: text, Program: "echo"}
	}
	p.out = append(p.out, cmds[:len(cmds)-1]...)
	return cmds[len(cmds)-1]
}

// psParseArgs splits arguments into switches, named values and positional
// values, resolving PowerShell's abbreviated parameter names by prefix.
func psParseArgs(toks []psToken, spec psSpec, sc *psScope) (switches []string, vals map[string][]Arg, pos []Arg) {
	vals = map[string][]Arg{}
	all := append(append(append([]string{}, spec.switches...), spec.valued...), append(spec.readP, spec.writeP...)...)
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind == psWord && t.literal && !t.quoted && len(t.value) > 1 && t.value[0] == '-' && !isNumber(t.value) {
			name, attached, hasValue := strings.Cut(strings.ToLower(t.value[1:]), ":")
			full := psResolveParam(name, all)
			if contains(spec.switches, full) {
				switches = append(switches, full)
				continue
			}
			if full == "" {
				continue // unknown parameter: ignored
			}
			if hasValue {
				vals[full] = append(vals[full], Arg{Value: attached, Literal: true, Pattern: attached, NotFlag: true})
			} else if i+1 < len(toks) {
				vals[full] = append(vals[full], sc.value(toks[i+1]))
				i++
			}
			continue
		}
		pos = append(pos, sc.value(t))
	}
	return switches, vals, pos
}

func psResolveParam(name string, known []string) string {
	if contains(known, name) {
		return name
	}
	match := ""
	for _, k := range known {
		if strings.HasPrefix(k, name) {
			if match != "" && match != k {
				return "" // ambiguous
			}
			match = k
		}
	}
	return match
}

func psHasParam(toks []psToken, names ...string) bool {
	for _, t := range toks {
		if t.literal && !t.quoted && strings.HasPrefix(t.value, "-") && psResolveParam(strings.ToLower(t.value[1:]), names) != "" {
			return true
		}
	}
	return false
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func isNumber(v string) bool {
	for _, c := range strings.TrimPrefix(v, "-") {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}
