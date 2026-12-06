package tokens

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Lines in the shape Claude Code writes them: one response logged three
// times with the same message id, a local placeholder, and a 1-hour cache.
const claudeFixture = `{"type":"user","sessionId":"s1","cwd":"/w/app","timestamp":"2026-12-05T10:00:00Z","message":{"role":"user","content":"hi"}}
{"type":"assistant","sessionId":"s1","cwd":"/w/app","timestamp":"2026-12-05T10:00:01Z","message":{"id":"msg_1","model":"claude-opus-5-5","usage":{"input_tokens":2,"cache_creation_input_tokens":1000,"cache_read_input_tokens":5000,"output_tokens":300,"output_tokens_details":{"thinking_tokens":100},"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":1000}}}}
{"type":"assistant","sessionId":"s1","cwd":"/w/app","timestamp":"2026-12-05T10:00:01Z","message":{"id":"msg_1","model":"claude-opus-5-5","usage":{"input_tokens":2,"cache_creation_input_tokens":1000,"cache_read_input_tokens":5000,"output_tokens":300,"output_tokens_details":{"thinking_tokens":100},"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":1000}}}}
{"type":"assistant","sessionId":"s1","cwd":"/w/app","timestamp":"2026-12-05T10:00:01Z","message":{"id":"msg_1","model":"claude-opus-5-5","usage":{"input_tokens":2,"cache_creation_input_tokens":1000,"cache_read_input_tokens":5000,"output_tokens":300,"output_tokens_details":{"thinking_tokens":100},"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":1000}}}}
{"type":"assistant","sessionId":"s1","cwd":"/w/app","timestamp":"2026-12-05T10:00:02Z","message":{"id":"msg_x","model":"<synthetic>","usage":{"input_tokens":0,"output_tokens":0}}}
{"type":"assistant","sessionId":"s1","cwd":"/w/app","timestamp":"2026-12-05T10:01:00Z","message":{"id":"msg_2","model":"claude-opus-5-5","usage":{"input_tokens":10,"cache_creation_input_tokens":200,"cache_read_input_tokens":6000,"output_tokens":50}}}
`

// A Codex session with per-response records (and the running totals it
// also writes), then a model change between turns.
const codexFixture = `{"timestamp":"2026-12-05T18:42:48Z","type":"session_meta","payload":{"id":"cx1","cwd":"C:\\w\\api"}}
{"timestamp":"2026-12-05T18:42:49Z","type":"turn_context","payload":{"model":"gpt-6.2-sol","cwd":"C:\\w\\api"}}
{"timestamp":"2026-12-05T18:43:31Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":16716,"cached_input_tokens":13696,"output_tokens":133},"last_token_usage":{"input_tokens":16716,"cached_input_tokens":13696,"output_tokens":133}}}}
{"timestamp":"2026-12-05T18:43:31Z","type":"token_usage_record","payload":{"session_id":"cx1","response_id":"resp_a","model":"gpt-6.2-sol","usage":{"input_tokens":16716,"cached_input_tokens":13696,"cache_write_input_tokens":0,"output_tokens":133,"reasoning_output_tokens":0}}}
{"timestamp":"2026-12-05T18:44:00Z","type":"token_usage_record","payload":{"session_id":"cx1","response_id":"resp_b","usage":{"input_tokens":20000,"cached_input_tokens":16000,"output_tokens":400,"reasoning_output_tokens":120}}}
`

// An older Codex version: running totals only, one event repeated.
const codexOldFixture = `{"timestamp":"2026-11-29T09:00:00Z","type":"session_meta","payload":{"id":"cx0","cwd":"/w/old"}}
{"timestamp":"2026-11-29T09:00:01Z","type":"turn_context","payload":{"model":"gpt-6.1-sol"}}
{"timestamp":"2026-11-29T09:00:05Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":1000,"cached_input_tokens":0,"output_tokens":10},"last_token_usage":{"input_tokens":1000,"cached_input_tokens":0,"output_tokens":10}}}}
{"timestamp":"2026-11-29T09:00:05Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":1000,"cached_input_tokens":0,"output_tokens":10},"last_token_usage":{"input_tokens":1000,"cached_input_tokens":0,"output_tokens":10}}}}
{"timestamp":"2026-11-29T09:01:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":3000,"cached_input_tokens":900,"output_tokens":30},"last_token_usage":{"input_tokens":2000,"cached_input_tokens":900,"output_tokens":20}}}}
`

func home(t *testing.T) string {
	t.Helper()
	h := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(h, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".claude/projects/w-app/s1.jsonl", claudeFixture)
	write(".codex/sessions/2026/12/05/rollout-a.jsonl", codexFixture)
	write(".codex/sessions/2026/11/29/rollout-b.jsonl", codexOldFixture)
	t.Setenv("CODEX_HOME", "")
	return h
}

func openStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func byAgentModel(t *testing.T, s *Store) map[string]Row {
	t.Helper()
	rows, err := s.Daily(context.Background(), time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), DefaultPrices())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Row{}
	for _, r := range rows {
		k := r.Agent + "/" + r.Model
		x := out[k]
		x.Add(r.Totals)
		x.Sessions += r.Sessions
		x.Project = r.Project
		out[k] = x
	}
	return out
}

func TestScanCountsEachCallOnce(t *testing.T) {
	h := home(t)
	s := openStore(t)
	ctx := context.Background()
	if res, err := s.Scan(ctx, Sources(h)); err != nil || res.Calls != 6 {
		t.Fatalf("first scan: %+v %v (want 2 claude + 2 codex + 2 old codex)", res, err)
	}
	if res, _ := s.Scan(ctx, Sources(h)); res.Calls != 0 || res.Files != 0 {
		t.Fatalf("an unchanged file is not read again: %+v", res)
	}
	got := byAgentModel(t, s)
	c := got["claude-code/claude-opus-5-5"]
	want := Totals{Calls: 2, Input: 12, CacheRead: 11000, CacheWrite5m: 200, CacheWrite1h: 1000, Output: 350, Reasoning: 100}
	if c.Totals != want || c.Project != "app" {
		t.Fatalf("claude: %+v (want %+v, project app)", c, want)
	}
	// Codex: records only (the running total of the same session is not added).
	x := got["codex/gpt-6.2-sol"]
	if x.Calls != 2 || x.Input != (16716-13696)+(20000-16000) || x.CacheRead != 13696+16000 || x.Output != 533 || x.Reasoning != 120 || x.Project != "api" {
		t.Fatalf("codex: %+v", x)
	}
	// Older Codex: steps between running totals, a repeated event once.
	o := got["codex/gpt-6.1-sol"]
	if o.Calls != 2 || o.Input != 1000+1100 || o.CacheRead != 900 || o.Output != 30 {
		t.Fatalf("old codex: %+v", o)
	}
}

func TestScanReadsOnlyCompleteLinesAndFollowsGrowth(t *testing.T) {
	h := t.TempDir()
	p := filepath.Join(h, ".claude", "projects", "w", "s.jsonl")
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	lines := strings.SplitAfter(claudeFixture, "\n")
	half := lines[5][:40] // the agent is still writing this line
	if err := os.WriteFile(p, []byte(strings.Join(lines[:5], "")+half), 0o600); err != nil {
		t.Fatal(err)
	}
	s := openStore(t)
	ctx := context.Background()
	if res, _ := s.Scan(ctx, Sources(h)); res.Calls != 1 {
		t.Fatalf("before the line is finished: %+v", res)
	}
	if err := os.WriteFile(p, []byte(claudeFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, _ := s.Scan(ctx, Sources(h)); res.Calls != 1 {
		t.Fatalf("the finished line is read once: %+v", res)
	}
	// Rewritten shorter (an agent compacting a file): read again, nothing doubled.
	if err := os.WriteFile(p, []byte(lines[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, _ := s.Scan(ctx, Sources(h)); res.Calls != 0 {
		t.Fatalf("a rewritten file adds nothing already counted: %+v", res)
	}
}

func TestPrices(t *testing.T) {
	ps := DefaultPrices()
	opus, ok := ps.Lookup("us.anthropic.claude-opus-5-5-v1:0")
	if !ok || opus.Input != 4 {
		t.Fatalf("bedrock id: %+v %v", opus, ok)
	}
	if o5, _ := ps.Lookup("claude-opus-5"); o5.Input != 5 {
		t.Fatalf("claude-opus-5 is not opus 5.5: %+v", o5)
	}
	if _, ok := ps.Lookup("gpt-6.2-sol"); ok {
		t.Fatal("no made-up price for models outside the table")
	}
	// 1M uncached input, 1M output, 1M cache read, 1M 5-minute and 1M 1-hour writes on Opus 5.5.
	all := Totals{Input: 1e6, Output: 1e6, CacheRead: 1e6, CacheWrite5m: 1e6, CacheWrite1h: 1e6}
	if c := opus.Cost("", all); math.Abs(c-(4+20+0.20+5+8)) > 1e-9 {
		t.Fatalf("opus cost: %v", c)
	}
	h, _ := ps.Lookup("claude-haiku-5-5")
	if h.Tier(100_000) != "" || h.Tier(100_001) != "long" {
		t.Fatal("haiku tier boundary")
	}
	if c := h.Cost("long", Totals{Input: 1e6}); math.Abs(c-0.50) > 1e-9 {
		t.Fatalf("haiku long price: %v", c)
	}
	over := ps.With(Prices{"gpt-6.2-sol": {Input: 1, Output: 8, CacheRead: 0.1}})
	if g, ok := over.Lookup("gpt-6.2-sol"); !ok || g.Output != 8 {
		t.Fatal("admin override")
	}
	if NormalizeModel("claude-opus-4-5-20251101") != "claude-opus-4-5" || NormalizeModel("claude-opus-5-5[1m]") != "claude-opus-5-5" {
		t.Fatal("normalize")
	}
}
