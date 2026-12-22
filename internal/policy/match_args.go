package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/EfraHdz-git/owlid/internal/event"
)

// ArgMatch tests one argument of a tool call: business rules such as
// "payments over 10000" or "email to anyone outside the company". Every
// condition that is set must hold. An array argument matches when any of
// its elements does (any recipient outside the company).
type ArgMatch struct {
	Gt  *float64 `yaml:"gt,omitempty"`
	Gte *float64 `yaml:"gte,omitempty"`
	Lt  *float64 `yaml:"lt,omitempty"`
	Lte *float64 `yaml:"lte,omitempty"`
	// In and NotIn are globs on the value as text, ignoring case.
	In    []string `yaml:"in,omitempty"`
	NotIn []string `yaml:"not_in,omitempty"`
}

func (a ArgMatch) numeric() bool { return a.Gt != nil || a.Gte != nil || a.Lt != nil || a.Lte != nil }

func (a ArgMatch) validate() error {
	if !a.numeric() && len(a.In) == 0 && len(a.NotIn) == 0 {
		return errors.New("needs one of gt, gte, lt, lte, in, not_in")
	}
	for _, p := range slices.Concat(a.In, a.NotIn) {
		if _, err := path.Match(strings.ToLower(p), ""); err != nil {
			return fmt.Errorf("invalid pattern %q", p)
		}
	}
	return nil
}

// argsOK applies a rule's args conditions to the call's input (all must
// hold). uncertain is true when an argument is present but cannot be read
// as the rule needs (a non-numeric amount): a restrictive rule then still
// applies, as an escalation, so an odd encoding cannot slip past it.
func argsOK(conds map[string]ArgMatch, raw json.RawMessage, restrictive bool) (ok, uncertain bool) {
	if len(conds) == 0 {
		return true, false
	}
	var input any
	if len(raw) == 0 || json.Unmarshal(raw, &input) != nil {
		return false, false
	}
	for key, c := range conds {
		v, found := lookup(input, key)
		if !found {
			return false, false
		}
		hit, odd := c.matches(v)
		switch {
		case hit:
		case odd && restrictive:
			uncertain = true
		default:
			return false, false
		}
	}
	return true, uncertain
}

// lookup follows a dotted key ("payment.amount") through objects.
func lookup(v any, key string) (any, bool) {
	for _, part := range strings.Split(key, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[part]; !ok {
			return nil, false
		}
	}
	return v, true
}

// matches tests a value; odd is true when it cannot be read as needed.
func (a ArgMatch) matches(v any) (hit, odd bool) {
	if list, ok := v.([]any); ok {
		for _, e := range list {
			h, o := a.matches(e)
			if h {
				return true, false
			}
			odd = odd || o
		}
		return false, odd
	}
	if a.numeric() {
		n, ok := number(v)
		if !ok {
			return false, true
		}
		if (a.Gt != nil && !(n > *a.Gt)) || (a.Gte != nil && !(n >= *a.Gte)) ||
			(a.Lt != nil && !(n < *a.Lt)) || (a.Lte != nil && !(n <= *a.Lte)) {
			return false, false
		}
	}
	if len(a.In) > 0 || len(a.NotIn) > 0 {
		s, ok := text(v)
		if !ok {
			return false, true
		}
		if len(a.In) > 0 && !anyGlob(a.In, s) {
			return false, false
		}
		if len(a.NotIn) > 0 && anyGlob(a.NotIn, s) {
			return false, false
		}
	}
	return true, false
}

func number(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case string: // "12000.50", "12,000"
		n, err := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(x), ",", ""), 64)
		return n, err == nil
	}
	return 0, false
}

func text(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return "", false
}

func anyGlob(patterns []string, s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return slices.ContainsFunc(patterns, func(p string) bool {
		ok, _ := path.Match(strings.ToLower(p), s)
		return ok
	})
}

// principalOK applies a rule's agent and process conditions: they match
// only calls from a registered autonomous agent (the agent API).
func principalOK(m *Matcher, p *event.Principal) bool {
	if len(m.Principal) == 0 && len(m.Process) == 0 {
		return true
	}
	if p == nil {
		return false
	}
	return (len(m.Principal) == 0 || anyGlob(m.Principal, p.ID)) &&
		(len(m.Process) == 0 || anyGlob(m.Process, p.Process))
}
