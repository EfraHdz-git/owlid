package tokens

import (
	"sort"
	"strings"
)

// PricesAsOf is the date of the built-in list price table.
const PricesAsOf = "2026-12-05"

// Price is a model's list price in US dollars per million tokens. Cache
// writes default to 1.25x (5-minute) and 2x (1-hour) the input price, as
// Anthropic bills them. A model priced by prompt size has a Long price for
// requests whose prompt exceeds LongAbove tokens.
type Price struct {
	Input        float64 `yaml:"input" json:"input"`
	Output       float64 `yaml:"output" json:"output"`
	CacheRead    float64 `yaml:"cache_read" json:"cache_read"`
	CacheWrite5m float64 `yaml:"cache_write_5m,omitempty" json:"cache_write_5m,omitempty"`
	CacheWrite1h float64 `yaml:"cache_write_1h,omitempty" json:"cache_write_1h,omitempty"`
	LongAbove    int64   `yaml:"long_above,omitempty" json:"long_above,omitempty"`
	Long         *Price  `yaml:"long,omitempty" json:"long,omitempty"`
}

// Prices maps a model id (or the start of one) to its price.
type Prices map[string]Price

func p(in, out, read float64) Price { return Price{Input: in, Output: out, CacheRead: read} }

// DefaultPrices are Anthropic's published list prices (PricesAsOf).
// Providers without a price here (OpenAI's Codex models among them) are
// counted in tokens and shown as unpriced until an admin sets a price.
func DefaultPrices() Prices {
	haiku := Price{Input: 0.10, Output: 0.50, CacheRead: 0.01, LongAbove: 100_000}
	long := Price{Input: 0.50, Output: 2.50, CacheRead: 0.05}
	haiku.Long = &long
	return Prices{
		"claude-fable-5-2":  p(8, 40, 0.20),
		"claude-mythos-5-2": p(8, 40, 0.20),
		"claude-fable-5-1":  p(10, 50, 0.25),
		"claude-mythos-5-1": p(10, 50, 0.25),
		"claude-fable-5":    p(10, 50, 1.00),
		"claude-mythos-5":   p(10, 50, 1.00),
		"claude-opus-5-5":   p(4, 20, 0.20),
		"claude-opus-5":     p(5, 25, 0.50),
		"claude-opus-4-8":   p(5, 25, 0.50),
		"claude-opus-4-7":   p(5, 25, 0.50),
		"claude-opus-4-6":   p(5, 25, 0.50),
		"claude-opus-4-5":   p(5, 25, 0.50),
		"claude-sonnet-5-5": p(2, 10, 0.10),
		"claude-sonnet-5":   p(2, 10, 0.20),
		"claude-sonnet-4-6": p(3, 15, 0.30),
		"claude-sonnet-4-5": p(3, 15, 0.30),
		"claude-haiku-5-5":  haiku,
		"claude-haiku-4-5":  p(1, 5, 0.10),
	}
}

// With returns the prices with overrides applied (an admin's own prices,
// for a negotiated rate or a provider not in the table).
func (ps Prices) With(over Prices) Prices {
	out := Prices{}
	for k, v := range ps {
		out[k] = v
	}
	for k, v := range over {
		out[NormalizeModel(k)] = v
	}
	return out
}

// Lookup finds a model's price: the exact id, else the longest id the
// model starts with ("claude-opus-5-5-fast" is priced as claude-opus-5-5
// only if no closer entry exists; "claude-opus-5" never matches
// claude-opus-5-5, which has its own entry).
func (ps Prices) Lookup(model string) (Price, bool) {
	model = NormalizeModel(model)
	if v, ok := ps[model]; ok {
		return v, true
	}
	keys := make([]string, 0, len(ps))
	for k := range ps {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		if strings.HasPrefix(model, k+"-") {
			return ps[k], true
		}
	}
	return Price{}, false
}

// Tier is "long" for a call whose prompt is above the model's threshold.
func (pr Price) Tier(prompt int64) string {
	if pr.Long != nil && pr.LongAbove > 0 && prompt > pr.LongAbove {
		return "long"
	}
	return ""
}

// Totals are summed token counts.
type Totals struct {
	Calls        int64 `json:"calls"`
	Input        int64 `json:"input"`
	CacheRead    int64 `json:"cache_read"`
	CacheWrite5m int64 `json:"cache_write_5m"`
	CacheWrite1h int64 `json:"cache_write_1h"`
	Output       int64 `json:"output"`
	Reasoning    int64 `json:"reasoning"`
}

// Add adds another's counts.
func (t *Totals) Add(o Totals) {
	t.Calls += o.Calls
	t.Input += o.Input
	t.CacheRead += o.CacheRead
	t.CacheWrite5m += o.CacheWrite5m
	t.CacheWrite1h += o.CacheWrite1h
	t.Output += o.Output
	t.Reasoning += o.Reasoning
}

// Tokens is every token counted (reasoning is part of output).
func (t Totals) Tokens() int64 {
	return t.Input + t.CacheRead + t.CacheWrite5m + t.CacheWrite1h + t.Output
}

// Cost is the list price of the totals in US dollars, at the given tier.
func (pr Price) Cost(tier string, t Totals) float64 {
	if tier == "long" && pr.Long != nil {
		pr = *pr.Long
	}
	w5, w1 := pr.CacheWrite5m, pr.CacheWrite1h
	if w5 == 0 {
		w5 = pr.Input * 1.25
	}
	if w1 == 0 {
		w1 = pr.Input * 2
	}
	return (float64(t.Input)*pr.Input + float64(t.CacheRead)*pr.CacheRead + float64(t.CacheWrite5m)*w5 +
		float64(t.CacheWrite1h)*w1 + float64(t.Output)*pr.Output) / 1e6
}
