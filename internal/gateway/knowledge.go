package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/bundles"
)

// Company knowledge through the gateway (slice 4e): every bundle is an MCP
// prompt (agents without a global rules file, such as Cursor, get them this
// way), and company_context_search finds the right section of the
// company's rules, skills and tool descriptions.

// SearchTool is the gateway's own tool.
const SearchTool = "company_context_search"

// Knowledge supplies the company's bundles (the daemon).
type Knowledge interface {
	Knowledge(ctx context.Context) (*bundles.Context, error)
}

// syncKnowledge registers one prompt per bundle and drops the ones that
// went away; it keeps the bundles for search.
func (g *Gateway) syncKnowledge(ctx context.Context) {
	src, ok := g.opts.Company.(Knowledge)
	if !ok {
		return
	}
	bc, err := src.Knowledge(ctx)
	if err != nil {
		return
	}
	g.mu.Lock()
	same := g.prompts != nil && bc.Version == g.knowledgeVersion
	g.knowledgeVersion = bc.Version
	g.mu.Unlock()
	if same {
		return // unchanged: do not make agents reload their prompts
	}
	want := map[string]bool{}
	for _, b := range bc.Bundles {
		if len(b.Agents) > 0 && !containsAgent(b.Agents, string(g.opts.Agent)) {
			continue
		}
		name := "owlid-" + b.Name
		want[name] = true
		body := fmt.Sprintf("# %s (company %s, %s)\n\n%s", b.Title, b.Kind, b.Classification, strings.TrimSpace(b.Content))
		desc := b.Description
		if desc == "" {
			desc = "Company " + b.Kind + ": " + b.Title
		}
		g.server.AddPrompt(&mcp.Prompt{Name: name, Title: b.Title, Description: desc},
			func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
				return &mcp.GetPromptResult{Description: desc, Messages: []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: body}}}}, nil
			})
	}
	g.mu.Lock()
	var gone []string
	for name := range g.prompts {
		if !want[name] {
			gone = append(gone, name)
		}
	}
	g.prompts, g.knowledge = want, bc.Bundles
	g.mu.Unlock()
	if len(gone) > 0 {
		g.server.RemovePrompts(gone...)
	}
}

func containsAgent(list []string, a string) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}

// addSearchTool registers company_context_search.
func (g *Gateway) addSearchTool() {
	g.server.AddTool(&mcp.Tool{
		Name:  SearchTool,
		Title: "Search company knowledge",
		Description: "Search the company's rules, skills and tool descriptions (from Owlid). Use it before guessing a company " +
			"convention, a deployment step or which company tool to use.",
		InputSchema: map[string]any{"type": "object", "required": []string{"query"}, "properties": map[string]any{
			"query": map[string]any{"type": "string", "description": "what you need to know, in a few words"},
			"limit": map[string]any{"type": "integer", "description": "how many sections to return (default 5)"}}},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var in struct {
			Query string `json:"query"`
			Limit int    `json:"limit"`
		}
		_ = json.Unmarshal(req.Params.Arguments, &in)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: g.search(in.Query, in.Limit)}}}, nil
	})
}

type section struct {
	source, heading, text string
}

// sections splits bundles at their headings and adds one section per
// company tool, so results are focused.
func (g *Gateway) sections() []section {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []section
	for _, b := range g.knowledge {
		if len(b.Agents) > 0 && !containsAgent(b.Agents, string(g.opts.Agent)) {
			continue
		}
		src := fmt.Sprintf("%s (company %s)", b.Title, b.Kind)
		cur := section{source: src, heading: b.Title}
		for _, line := range strings.Split(b.Content, "\n") {
			if strings.HasPrefix(line, "#") && strings.TrimSpace(cur.text) != "" {
				out = append(out, cur)
				cur = section{source: src, heading: strings.TrimSpace(strings.TrimLeft(line, "# "))}
				continue
			}
			if strings.HasPrefix(line, "#") {
				cur.heading = strings.TrimSpace(strings.TrimLeft(line, "# "))
				continue
			}
			cur.text += line + "\n"
		}
		if strings.TrimSpace(cur.text) != "" {
			out = append(out, cur)
		}
	}
	return append(out, g.companyDocs...)
}

func words(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r <= 127
	})
}

// search scores sections by query words (headings count triple).
func (g *Gateway) search(query string, limit int) string {
	if limit <= 0 || limit > 10 {
		limit = 5
	}
	q := words(query)
	type hit struct {
		s     section
		score int
	}
	var hits []hit
	for _, s := range g.sections() {
		head, body := words(s.heading+" "+s.source), words(s.text)
		score := 0
		for _, w := range q {
			if len(w) < 3 {
				continue
			}
			for _, h := range head {
				if strings.HasPrefix(h, w) {
					score += 3
				}
			}
			for _, b := range body {
				if strings.HasPrefix(b, w) {
					score++
				}
			}
		}
		if score > 0 {
			hits = append(hits, hit{s, score})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	if len(hits) == 0 {
		return "No company knowledge matches \"" + query + "\". Ask the user, or follow general good practice."
	}
	var b strings.Builder
	for i, h := range hits {
		if i == limit {
			break
		}
		fmt.Fprintf(&b, "## %s\nSource: %s\n\n%s\n\n", h.s.heading, h.s.source, strings.TrimSpace(h.s.text))
	}
	return strings.TrimSpace(b.String())
}
