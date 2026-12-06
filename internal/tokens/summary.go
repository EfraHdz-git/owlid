package tokens

import (
	"sort"
)

// Group is the tokens and list-price cost of one group of rows (a person,
// a model, a day...). Cost covers only priced models; Unpriced counts the
// tokens of models with no price, so a total is never silently low.
type Group struct {
	Name string  `json:"name"`
	Cost float64 `json:"cost"`
	// Unpriced is the number of tokens from models without a price.
	Unpriced int64 `json:"unpriced_tokens"`
	Tokens   int64 `json:"tokens"`
	Totals
}

// Summary is grouped usage with its total.
type Summary struct {
	Total    Group    `json:"total"`
	Groups   []Group  `json:"groups"`
	Unpriced []string `json:"unpriced_models,omitempty"`
	PricesAs string   `json:"prices_as_of"`
}

// Summarize groups rows by key and prices them, most expensive first
// (then most tokens).
func Summarize(rows []Row, prices Prices, key func(Row) string) Summary {
	groups := map[string]*Group{}
	sum := Summary{Total: Group{Name: "total"}, PricesAs: PricesAsOf}
	unpriced := map[string]bool{}
	for _, r := range rows {
		k := key(r)
		g := groups[k]
		if g == nil {
			g = &Group{Name: k}
			groups[k] = g
		}
		cost, priced := 0.0, false
		if pr, ok := prices.Lookup(r.Model); ok {
			cost, priced = pr.Cost(r.Tier, r.Totals), true
		} else {
			unpriced[r.Model] = true
		}
		for _, x := range []*Group{g, &sum.Total} {
			x.Add(r.Totals)
			x.Tokens += r.Tokens()
			x.Cost += cost
			if !priced {
				x.Unpriced += r.Tokens()
			}
		}
	}
	for _, g := range groups {
		sum.Groups = append(sum.Groups, *g)
	}
	sort.Slice(sum.Groups, func(i, j int) bool {
		a, b := sum.Groups[i], sum.Groups[j]
		if a.Cost != b.Cost {
			return a.Cost > b.Cost
		}
		if a.Tokens != b.Tokens {
			return a.Tokens > b.Tokens
		}
		return a.Name < b.Name
	})
	for m := range unpriced {
		sum.Unpriced = append(sum.Unpriced, m)
	}
	sort.Strings(sum.Unpriced)
	return sum
}

// Keys group rows by a dimension name (day, agent, model, project).
func Keys(by string) (func(Row) string, bool) {
	switch by {
	case "day":
		return func(r Row) string { return r.Day }, true
	case "agent":
		return func(r Row) string { return r.Agent }, true
	case "model":
		return func(r Row) string { return r.Model }, true
	case "project", "repo":
		return func(r Row) string { return r.Project }, true
	}
	return nil, false
}
