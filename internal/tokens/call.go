// Package tokens counts the tokens AI coding agents use, from the files the
// agents themselves write on the developer's machine (Claude Code
// transcripts, Codex session files), and prices them. Only counts leave the
// machine: model, tokens, day, project. Never prompts or code.
package tokens

import (
	"strings"
	"time"
)

// Call is one model request, as the agent recorded it. Input counts only
// tokens read without the cache; cached and cache-write tokens are separate
// because they are priced differently. Output includes reasoning
// (thinking) tokens, which are also given alone for information.
type Call struct {
	Agent        string // claude-code, codex
	ID           string // the provider's message or response id (one call, however often logged)
	Session      string
	Project      string // the folder the agent worked in
	Model        string
	Time         time.Time
	Input        int64
	CacheRead    int64
	CacheWrite5m int64
	CacheWrite1h int64
	Output       int64
	Reasoning    int64
}

// Prompt is the size of the request's prompt (all input, cached or not),
// which some models price by.
func (c Call) Prompt() int64 { return c.Input + c.CacheRead + c.CacheWrite5m + c.CacheWrite1h }

// Total is every token of the call.
func (c Call) Total() int64 { return c.Prompt() + c.Output }

// NormalizeModel maps provider spellings to one model id: Bedrock and
// Vertex prefixes, date suffixes and context markers are removed
// ("us.anthropic.claude-opus-4-5-20251101-v1:0" is "claude-opus-4-5").
func NormalizeModel(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	if i := strings.Index(m, "["); i > 0 {
		m = m[:i] // claude-opus-5-5[1m]
	}
	for _, p := range []string{"global.", "us.", "eu.", "apac.", "anthropic.", "openai/", "anthropic/"} {
		m = strings.TrimPrefix(m, p)
	}
	m = strings.TrimPrefix(m, "anthropic.")
	if i := strings.Index(m, "-v1:"); i > 0 {
		m = m[:i]
	}
	if i := strings.Index(m, "@"); i > 0 {
		m = m[:i] // vertex: claude-opus-4-5@20251101
	}
	// A trailing date (-20251101) is not part of the model's name.
	if i := strings.LastIndex(m, "-"); i > 0 && len(m)-i == 9 && allDigits(m[i+1:]) {
		m = m[:i]
	}
	return m
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}
