package notify

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/policy"
)

// Plain words for people deciding a request: what the agent says it is
// doing (its own claim), and what Owlid sees the action do. Neither
// replaces the exact action, which approval screens keep visible.

// PhoneLine is a request as one short, plain line for a phone (WhatsApp,
// whose template parameters must be a single line): who wants to do what,
// the risk and why it needs a person, and how to decide. No command, rule names or ids:
// the review page shows those. decide is the closing instruction ("Open
// to decide: <link>").
func PhoneLine(r approval.Request, machine, decide string) string {
	tc := r.ToolCall
	where := filepath.Base(filepath.FromSlash(tc.Cwd))
	if where == "." || where == "" || where == "/" {
		where = machine
	}
	what := "wants to " + baseVerb(Action(tc)) // Owlid's own words: "wants to run curl and grep"
	if tc.Intent != "" {
		what = "wants to: " + strings.TrimSuffix(tc.Intent, ".") // the agent's words, as it wrote them
	}
	tier := string(r.Hit.Tier)
	if tier == "" {
		tier = "medium"
	}
	line := fmt.Sprintf("%s in %s %s. %s risk: %s.",
		agentName(tc.Agent), where, what, strings.ToUpper(tier[:1])+tier[1:], plainReason(r.Hit.Message))
	if decide != "" {
		line += " " + decide
	}
	return Redact(strings.Join(strings.Fields(line), " "))
}

func upper(r rune) bool { return r >= 'A' && r <= 'Z' }

// baseVerb turns Owlid's summary ("Runs curl; writes no files") into what
// follows "wants to" ("run curl; writes no files").
func baseVerb(action string) string {
	for third, base := range map[string]string{"Runs ": "run ", "Changes ": "change ", "Reads ": "read ", "Fetches ": "fetch ",
		"Uses ": "use ", "Starts ": "start ", "Asks ": "ask "} {
		if rest, ok := strings.CutPrefix(action, third); ok {
			return base + rest
		}
	}
	return strings.ToLower(action[:1]) + action[1:]
}

// PhoneExplained is PhoneLine when Owlid's assistant (the lead agent)
// explained the request in plain words: who needs the person's OK, the
// risk level, the explanation, and how to decide.
func PhoneExplained(r approval.Request, machine, explain, decide string) string {
	tc := r.ToolCall
	where := filepath.Base(filepath.FromSlash(tc.Cwd))
	if where == "." || where == "" || where == "/" {
		where = machine
	}
	tier := string(r.Hit.Tier)
	if tier == "" {
		tier = "medium"
	}
	line := fmt.Sprintf("%s in %s needs your OK (%s risk). %s", agentName(tc.Agent), where, tier, explain)
	if decide != "" {
		line += " " + decide
	}
	return Redact(strings.Join(strings.Fields(line), " "))
}

// plainReason turns a rule's message into the end of "Critical risk: ...":
// no closing period, no "a human must approve" (that is what the message
// is), and a lowercase first word.
func plainReason(m string) string {
	m = strings.TrimSpace(m)
	if m == "" {
		return "no rule covers this action"
	}
	for _, tail := range []string{"; a human must approve.", "; a human must approve", ". A human must approve.", "; a human must decide."} {
		m = strings.TrimSuffix(m, tail)
	}
	m = strings.TrimSuffix(m, ".")
	if r := []rune(m); len(r) > 1 && upper(r[0]) && !upper(r[1]) { // "The" -> "the", not "SSH" -> "sSH"
		r[0] += 'a' - 'A'
		m = string(r)
	}
	return m
}

// Purpose is the agent's stated intent, or a short description Owlid
// builds from the action when the agent gave none.
func Purpose(tc event.ToolCall) string {
	if tc.Intent != "" {
		return tc.Intent
	}
	return Action(tc)
}

// Action describes what the call does, from Owlid's own analysis.
func Action(tc event.ToolCall) string {
	n := tc.Normalized
	switch {
	case tc.Kind == event.KindShell || (tc.Kind == "" && n.Command != ""):
		return shellAction(n)
	}
	switch tc.Kind {
	case event.KindShell:
		return shellAction(n)
	case event.KindFileWrite:
		return "Changes " + names(n.Paths)
	case event.KindFileRead:
		return "Reads " + names(n.Paths)
	case event.KindWeb:
		return "Fetches " + strings.Join(n.URLs, ", ")
	case event.KindMCP:
		return "Uses the tool " + strings.TrimPrefix(strings.ReplaceAll(tc.Tool, "__", " "), "mcp ")
	case event.KindSpawnAgent:
		return "Starts another agent"
	case event.KindQuestion:
		return "Asks you a question"
	}
	return "Uses " + tc.Tool
}

func shellAction(n event.Normalized) string {
	if n.Shell != "" { // PowerShell: name the first command
		f := strings.Fields(n.Command)
		if len(f) == 0 {
			return "Runs a PowerShell command"
		}
		return "Runs PowerShell (" + f[0] + "...)"
	}
	cmds := policy.AnalyzeShell(n.Command)
	var progs, writes []string
	opaque := false
	for _, c := range cmds {
		if c.Opaque != "" {
			opaque = true
		}
		if c.Program != "" && !slices.Contains(progs, c.Program) && c.Program != "echo" && c.Program != "true" {
			progs = append(progs, c.Program)
		}
		for _, w := range c.Writes {
			if w != "/dev/null" && !slices.Contains(writes, w) {
				writes = append(writes, w)
			}
		}
	}
	if len(progs) == 0 {
		return "Runs a shell command"
	}
	out := "Runs " + list(progs, 5)
	switch {
	case len(writes) > 0:
		out += "; writes " + names(writes)
	case !opaque:
		out += "; writes no files"
	}
	return out
}

func names(paths []string) string {
	if len(paths) == 0 {
		return "files"
	}
	b := make([]string, 0, len(paths))
	for _, p := range paths {
		b = append(b, filepath.Base(filepath.FromSlash(p)))
	}
	return list(b, 3)
}

// list is "a, b and c" (and "n more" past max).
func list(items []string, max int) string {
	if len(items) > max {
		return strings.Join(items[:max], ", ") + fmt.Sprintf(" and %d more", len(items)-max)
	}
	if len(items) <= 1 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}
