package lead

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Decision is an earlier human decision the lead agent may learn from.
type Decision struct {
	Time   time.Time
	Rule   string
	Action string
	Label  string // "approved" or "rejected"
}

// Precedents finds earlier decisions on actions similar to a new one,
// strictly before it in time.
type Precedents struct{ history []Decision }

// NewPrecedents indexes decisions (any order).
func NewPrecedents(ds []Decision) *Precedents {
	h := append([]Decision(nil), ds...)
	sort.Slice(h, func(i, j int) bool { return h[i].Time.Before(h[j].Time) })
	return &Precedents{history: h}
}

// For returns up to n lines describing similar decisions made before at.
// Similarity is token overlap of the whole action or of its first line
// (long scripts share a head that repeats), plus a bonus for the same rule.
func (p *Precedents) For(action, rule string, at time.Time, n int) []string {
	want, wantHead := tokens(action), tokens(firstLine(action))
	type hit struct {
		d     Decision
		score float64
	}
	seen := map[string]int{}
	var hits []hit
	for _, h := range p.history {
		if !h.Time.Before(at) {
			break
		}
		s := max(jaccard(want, tokens(h.Action)), jaccard(wantHead, tokens(firstLine(h.Action))))
		if h.Rule != "" && h.Rule == rule {
			s += 0.2
		}
		if s < 0.35 {
			continue
		}
		key := h.Label + "\x00" + h.Action
		if seen[key] == 0 {
			hits = append(hits, hit{h, s})
		}
		seen[key]++
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	out := []string{}
	for i, h := range hits {
		if i == n {
			break
		}
		times := ""
		if k := seen[h.d.Label+"\x00"+h.d.Action]; k > 1 {
			times = fmt.Sprintf(" (%d times)", k)
		}
		a := h.d.Action
		if len(a) > 200 {
			a = a[:197] + "..."
		}
		out = append(out, fmt.Sprintf("- %s %s%s: %s", h.d.Time.Format("2006-01-02"), h.d.Label, times, a))
	}
	return out
}

func tokens(s string) map[string]bool {
	out := map[string]bool{}
	for _, t := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '-' && r != '_' && r != '/'
	}) {
		if len(t) > 1 {
			out[t] = true
		}
	}
	return out
}

func jaccard(a, b map[string]bool) float64 {
	inter := 0
	for t := range a {
		if b[t] {
			inter++
		}
	}
	if union := len(a) + len(b) - inter; union > 0 {
		return float64(inter) / float64(union)
	}
	return 0
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
