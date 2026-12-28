// Package policy loads Owlid policies and evaluates tool calls against them.
//
// Policies are YAML files layered in order (built-in, user, repo). Every
// matching rule is collected and the most severe decision wins, so a later
// layer can add restrictions freely but can only relax a rule by disabling it
// explicitly, and critical rules can never be disabled or replaced.
// See docs/ARCHITECTURE.md section 7.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"go.yaml.in/yaml/v3"

	"github.com/EfraHdz-git/owlid/internal/event"
)

// SchemaVersion is the only policy file version this build understands.
const SchemaVersion = 1

// Decision is a rule's verdict. The daemon turns Escalate into a concrete
// outcome (native prompt, remote human, park) based on mode and presence.
type Decision string

const (
	Allow    Decision = "allow"
	Escalate Decision = "escalate"
	Deny     Decision = "deny"
)

// severity orders decisions; unknown values rank highest (fail safe).
func (d Decision) severity() int {
	switch d {
	case Allow:
		return 0
	case Escalate:
		return 1
	default:
		return 2
	}
}

func (d Decision) valid() bool { return d == Allow || d == Escalate || d == Deny }

// File is one policy layer as written on disk.
type File struct {
	Version int       `yaml:"version"`
	Default *Fallback `yaml:"default,omitempty"`
	// Opaque is the verdict for shell commands that cannot be analyzed
	// statically (computed command names, eval of variables, curl | sh).
	// It defaults to escalate (high); it can never be relaxed below what a
	// critical rule decides for the same call, since rules are still applied.
	Opaque  *Fallback `yaml:"opaque,omitempty"`
	Disable []string  `yaml:"disable,omitempty"`
	// Allow turns existing rules into allows by id, keeping their match.
	// (Disabling a rule instead would fall through to the default verdict.)
	Allow []string `yaml:"allow,omitempty"`
	// Route assigns approvers to existing escalation rules by id.
	Route map[string][]string `yaml:"route,omitempty"`
	// RouteTiers assigns approvers by risk tier to every escalation that has
	// none (including the default and opaque verdicts), so a profile covers
	// rules added later too: a junior's critical actions go to @staff
	// instead of back to the junior.
	RouteTiers map[event.Tier][]string `yaml:"route_tiers,omitempty"`
	// TwoPerson lists routed escalation rules that need two different
	// approvers (the two-person rule). Once set by a locked layer, it stays.
	TwoPerson []string `yaml:"two_person,omitempty"`
	Rules     []Rule   `yaml:"rules"`

	// Source names the layer in error messages (for example a file path).
	Source string `yaml:"-"`
	// Locked layers (profiles) can be tightened by later layers but never
	// relaxed: their rules cannot be disabled, replaced or re-routed, and
	// their default and opaque verdicts cannot be made less severe.
	Locked bool `yaml:"-"`
}

// Fallback is the verdict for actions no rule matches.
type Fallback struct {
	Decision Decision   `yaml:"decision"`
	Tier     event.Tier `yaml:"tier"`
	Message  string     `yaml:"message,omitempty"`
}

// Rule is a single policy rule. All fields set in Match must match (AND);
// each list matches when any element matches (OR).
type Rule struct {
	ID       string     `yaml:"id"`
	Tier     event.Tier `yaml:"tier"`
	Decision Decision   `yaml:"decision"`
	Message  string     `yaml:"message,omitempty"`
	Match    Matcher    `yaml:"match"`
	// Approvers routes an escalation to a group (e.g. "@senior"). The
	// requester can never approve such a request themselves.
	Approvers []string `yaml:"approvers,omitempty"`
	// Quorum is set by a layer's two_person list: two different approvers.
	Quorum int `yaml:"-"`
}

// Matcher selects the tool calls (or shell commands) a rule applies to.
type Matcher struct {
	Kind    []event.Kind `yaml:"kind,omitempty"`
	Tool    []string     `yaml:"tool,omitempty"` // exact names or globs ("mcp__github__get_*")
	Path    []string     `yaml:"path,omitempty"`
	PathNot []string     `yaml:"path_not,omitempty"`
	// OutsideCwd matches file reads/writes whose path is outside the working
	// directory. It never matches shell commands.
	OutsideCwd bool `yaml:"outside_cwd,omitempty"`
	// Recursive matches shell commands that read whole directory trees
	// (grep -r, cp -r, tar c, ...) when a file inside them matches path.
	Recursive bool          `yaml:"recursive,omitempty"`
	Command   *CommandMatch `yaml:"command,omitempty"`
	// Args are conditions on the tool's arguments (dotted keys), for
	// business rules: {amount: {gt: 10000}}. Never matches shell commands.
	Args map[string]ArgMatch `yaml:"args,omitempty"`
	// Principal and Process match calls from registered autonomous agents
	// (globs on the agent id and its business process). A rule that sets
	// either never matches coding agents.
	Principal []string `yaml:"principal,omitempty"`
	Process   []string `yaml:"process,omitempty"`
	// SkipReads leaves out shell commands that only read: a known read-only
	// program (cat, grep, jq, ...) with no write target. owlid.tamper uses
	// it so reading an agent's settings is not "changing" them.
	SkipReads bool `yaml:"skip_reads,omitempty"`
	// ContentAny matches only when a matched file's content has one of
	// these regular expressions (case-insensitive), read from disk at
	// decision time. A file that exists but cannot be read counts as a
	// match; a missing one does not.
	ContentAny []string `yaml:"content_any,omitempty"`
}

// CommandMatch matches one simple shell command.
type CommandMatch struct {
	Program    []string `yaml:"program"`              // globs on the program base name
	Subcommand []string `yaml:"subcommand,omitempty"` // first non-flag argument
	FlagsAny   []string `yaml:"flags_any,omitempty"`  // short (r) or long (recursive) flag names
	ArgsAny    []string `yaml:"args_any,omitempty"`   // globs on individual arguments
	// PidNamesAny matches when a process-number argument ("kill 31292",
	// "taskkill /PID 31292") belongs, right now, to a program whose name
	// matches one of these globs. A number whose program cannot be looked
	// up on this system counts as a possible match for restrictive rules.
	PidNamesAny []string `yaml:"pid_names_any,omitempty"`
}

// Policy is the merged, validated result of all layers.
type Policy struct {
	Default    Fallback
	Opaque     Fallback
	Rules      []Rule
	RouteTiers map[event.Tier][]string
}

// Parse decodes and validates one policy layer. Unknown fields are errors.
func Parse(data []byte, source string) (*File, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	f.Source = source
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

// Validate reports every problem in the layer at once.
func (f *File) Validate() error {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: "+format, append([]any{f.Source}, args...)...))
	}
	if f.Version != SchemaVersion {
		bad("version must be %d, got %d", SchemaVersion, f.Version)
	}
	if d := f.Default; d != nil && (!d.Decision.valid() || !d.Tier.Valid()) {
		bad("default needs a valid decision and tier")
	}
	if o := f.Opaque; o != nil && (!o.Decision.valid() || !o.Tier.Valid()) {
		bad("opaque needs a valid decision and tier")
	}
	seen := map[string]bool{}
	for i, r := range f.Rules {
		where := fmt.Sprintf("rule %d (%s)", i, r.ID)
		switch {
		case r.ID == "":
			bad("rule %d has no id", i)
		case seen[r.ID]:
			bad("%s: duplicate id", where)
		}
		seen[r.ID] = true
		if !r.Decision.valid() {
			bad("%s: decision must be allow, escalate or deny", where)
		}
		if !r.Tier.Valid() {
			bad("%s: tier must be low, medium, high or critical", where)
		}
		if err := r.Match.validate(); err != nil {
			bad("%s: %v", where, err)
		}
		if len(r.Approvers) > 0 && r.Decision != Escalate {
			bad("%s: approvers only apply to escalate rules", where)
		}
		if err := validApprovers(r.Approvers); err != nil {
			bad("%s: %v", where, err)
		}
	}
	for id, groups := range f.Route {
		if err := validApprovers(groups); err != nil || len(groups) == 0 {
			bad("route %s: approvers must be a non-empty list of @groups", id)
		}
	}
	for tier, groups := range f.RouteTiers {
		if !tier.Valid() {
			bad("route_tiers: unknown tier %q", tier)
		}
		if err := validApprovers(groups); err != nil || len(groups) == 0 {
			bad("route_tiers %s: approvers must be a non-empty list of @groups", tier)
		}
	}
	return errors.Join(errs...)
}

func validApprovers(groups []string) error {
	for _, g := range groups {
		if len(g) < 2 || g[0] != '@' || strings.ContainsAny(g, " \t") {
			return fmt.Errorf("approver %q must look like @group", g)
		}
	}
	return nil
}

func (m Matcher) validate() error {
	if len(m.Kind) == 0 && len(m.Tool) == 0 && len(m.Path) == 0 && !m.OutsideCwd && m.Command == nil &&
		len(m.Args) == 0 && len(m.Principal) == 0 && len(m.Process) == 0 {
		return errors.New("match must set at least one of kind, tool, path, outside_cwd, command, args, principal, process")
	}
	if len(m.Args) > 0 && (m.Command != nil || slices.Contains(m.Kind, event.KindShell)) {
		return errors.New("args cannot match shell commands (use command)")
	}
	for k, a := range m.Args {
		if k == "" || strings.HasPrefix(k, ".") || strings.HasSuffix(k, ".") {
			return fmt.Errorf("args: invalid key %q", k)
		}
		if err := a.validate(); err != nil {
			return fmt.Errorf("args %s: %w", k, err)
		}
	}
	for _, re := range m.ContentAny {
		if _, err := regexp.Compile("(?i)" + re); err != nil {
			return fmt.Errorf("content_any %q: %w", re, err)
		}
	}
	if len(m.ContentAny) > 0 && len(m.Path) == 0 {
		return errors.New("content_any requires path")
	}
	for _, p := range slices.Concat(m.Principal, m.Process) {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("invalid pattern %q", p)
		}
	}
	if len(m.PathNot) > 0 && len(m.Path) == 0 {
		return errors.New("path_not requires path")
	}
	if m.Recursive && len(m.Path) == 0 {
		return errors.New("recursive requires path")
	}
	for _, k := range m.Kind {
		if !k.Valid() {
			return fmt.Errorf("unknown kind %q", k)
		}
	}
	if m.Command != nil {
		if len(m.Command.Program) == 0 {
			return errors.New("command.program is required")
		}
		if len(m.Kind) > 0 && !slices.Contains(m.Kind, event.KindShell) {
			return errors.New("command matcher requires kind shell")
		}
	}
	for _, p := range slices.Concat(m.Path, m.PathNot) {
		if !doublestar.ValidatePattern(p) {
			return fmt.Errorf("invalid path pattern %q", p)
		}
	}
	return nil
}

// Merge combines layers in order of increasing precedence into one Policy.
// A later layer may disable, replace or re-route earlier rules by id, except
// rules with tier critical and rules from a locked layer, which are permanent
// once declared. A locked layer's default and opaque verdicts can only be
// made more severe by later layers.
func Merge(layers ...*File) (*Policy, error) {
	p := &Policy{
		Default: Fallback{Decision: Escalate, Tier: event.TierMedium, Message: "No rule covers this action."},
		Opaque:  Fallback{Decision: Escalate, Tier: event.TierHigh},
	}
	index := map[string]int{}
	removed := map[int]bool{}
	lockedBy := map[int]string{} // rule index -> locked layer that declared or last set it
	var floorDefault, floorOpaque *Fallback
	tierLockedBy := map[event.Tier]string{}
	permanent := func(i int, verb, id string, f *File) error {
		if p.Rules[i].Tier == event.TierCritical {
			return fmt.Errorf("%s: cannot %s critical rule %q", f.Source, verb, id)
		}
		if src, ok := lockedBy[i]; ok && !f.Locked {
			return fmt.Errorf("%s: cannot %s rule %q from locked profile %s", f.Source, verb, id, src)
		}
		return nil
	}
	for _, f := range layers {
		if f == nil {
			continue
		}
		if err := setFallback(&p.Default, f.Default, &floorDefault, f, "default"); err != nil {
			return nil, err
		}
		if err := setFallback(&p.Opaque, f.Opaque, &floorOpaque, f, "opaque"); err != nil {
			return nil, err
		}
		for _, id := range f.Disable {
			i, ok := index[id]
			if !ok || removed[i] {
				continue
			}
			if err := permanent(i, "disable", id, f); err != nil {
				return nil, err
			}
			removed[i] = true
		}
		for _, id := range f.Allow {
			i, ok := index[id]
			if !ok || removed[i] {
				return nil, fmt.Errorf("%s: allow %q: no such rule", f.Source, id)
			}
			if err := permanent(i, "allow", id, f); err != nil {
				return nil, err
			}
			r := &p.Rules[i]
			r.Decision, r.Tier, r.Message, r.Approvers = Allow, event.TierLow, "", nil
			if f.Locked {
				lockedBy[i] = f.Source
			}
		}
		for _, r := range f.Rules {
			if i, ok := index[r.ID]; ok && !removed[i] {
				if err := permanent(i, "replace", r.ID, f); err != nil {
					return nil, err
				}
				p.Rules[i] = r
			} else {
				index[r.ID] = len(p.Rules)
				p.Rules = append(p.Rules, r)
			}
			if f.Locked {
				lockedBy[index[r.ID]] = f.Source
			}
		}
		for id, groups := range f.Route {
			i, ok := index[id]
			if !ok || removed[i] {
				return nil, fmt.Errorf("%s: route %q: no such rule", f.Source, id)
			}
			if p.Rules[i].Decision != Escalate {
				return nil, fmt.Errorf("%s: route %q: only escalate rules can have approvers", f.Source, id)
			}
			if src, ok := lockedBy[i]; ok && !f.Locked {
				return nil, fmt.Errorf("%s: cannot re-route rule %q from locked profile %s", f.Source, id, src)
			}
			p.Rules[i].Approvers = slices.Clone(groups)
			if f.Locked {
				lockedBy[i] = f.Source
			}
		}
		for _, id := range f.TwoPerson {
			i, ok := index[id]
			if !ok || removed[i] || p.Rules[i].Decision != Escalate || len(p.Rules[i].Approvers) == 0 {
				return nil, fmt.Errorf("%s: two_person %q: only routed escalate rules (with approvers) can need two approvers", f.Source, id)
			}
			p.Rules[i].Quorum = 2
		}
		for tier, groups := range f.RouteTiers {
			if src, ok := tierLockedBy[tier]; ok && !f.Locked {
				return nil, fmt.Errorf("%s: cannot re-route tier %s from locked profile %s", f.Source, tier, src)
			}
			if p.RouteTiers == nil {
				p.RouteTiers = map[event.Tier][]string{}
			}
			p.RouteTiers[tier] = slices.Clone(groups)
			if f.Locked {
				tierLockedBy[tier] = f.Source
			}
		}
	}
	out := p.Rules[:0]
	for i, r := range p.Rules {
		if !removed[i] {
			out = append(out, r)
		}
	}
	p.Rules = out
	return p, nil
}

// setFallback applies a layer's default or opaque verdict. Once a locked
// layer sets one, later unlocked layers may only make it more severe.
func setFallback(dst *Fallback, set *Fallback, floor **Fallback, f *File, name string) error {
	if set == nil {
		return nil
	}
	if *floor != nil && !f.Locked && lessSevere(*set, **floor) {
		return fmt.Errorf("%s: cannot relax %s below the locked profile's %s/%s", f.Source, name, (*floor).Decision, (*floor).Tier)
	}
	*dst = *set
	if f.Locked {
		v := *set
		*floor = &v
	}
	return nil
}

func lessSevere(a, b Fallback) bool {
	if a.Decision.severity() != b.Decision.severity() {
		return a.Decision.severity() < b.Decision.severity()
	}
	return a.Tier.Rank() < b.Tier.Rank()
}
