package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fixture struct {
	t    *testing.T
	home string
	s    *Store
	tick time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	s, err := Open(filepath.Join(root, "backups"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return &fixture{t: t, home: filepath.Join(root, "home"), s: s, tick: time.Now().Add(-time.Hour)}
}

// write sets a file's content with a new modification time (a backup pass
// skips files whose time did not change).
func (f *fixture) write(rel, content string) string {
	f.t.Helper()
	p := filepath.Join(f.home, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	f.tick = f.tick.Add(time.Second)
	if err := os.Chtimes(p, f.tick, f.tick); err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fixture) run() RunResult {
	f.t.Helper()
	res, err := f.s.Run(context.Background(), Sources(f.home))
	if err != nil {
		f.t.Fatal(err)
	}
	if res.Errors > 0 {
		f.t.Fatalf("backup pass had %d errors", res.Errors)
	}
	return res
}

func (f *fixture) content(path string) string {
	f.t.Helper()
	v, err := f.s.latest(path)
	if err != nil || v == nil {
		f.t.Fatalf("no version of %s: %v", path, err)
	}
	data, err := f.s.Content(*v)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(data)
}

const claudeLog = ".claude/projects/C--work-app/0f3c2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b.jsonl"

func TestSourcesKeepContextNotSettings(t *testing.T) {
	f := newFixture(t)
	f.write(claudeLog, "{}\n")
	f.write(".claude/projects/C--work-app/0f3c2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b/subagents/agent-1.jsonl", "{}\n")
	f.write(".claude/projects/C--work-app/memory/MEMORY.md", "- fact\n")
	f.write(".claude/CLAUDE.md", "rules\n")
	f.write(".claude/settings.json", "{}")
	f.write(".claude/.credentials.json", "{}")
	f.write(".codex/sessions/2026/12/06/rollout-2026-12-06T10-00-00-01a24be8-63f7-7162-b579-743bbfbf18d8.jsonl", "{}\n")
	f.write(".codex/auth.json", "{}")
	f.write(".codex/AGENTS.md", "rules\n")
	f.write(".gemini/GEMINI.md", "rules\n")

	got := map[string]Source{}
	for _, s := range Sources(f.home) {
		rel, _ := filepath.Rel(f.home, s.Path)
		got[filepath.ToSlash(rel)] = s
	}
	for _, never := range []string{".claude/settings.json", ".claude/.credentials.json", ".codex/auth.json"} {
		if _, ok := got[never]; ok {
			t.Errorf("%s must never be backed up", never)
		}
	}
	if s := got[claudeLog]; s.Kind != KindConversation || !s.Log || s.Session != "0f3c2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b" {
		t.Errorf("claude conversation: %+v", s)
	}
	if s := got[".claude/projects/C--work-app/0f3c2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b/subagents/agent-1.jsonl"]; s.Kind != KindPart || s.Session != "0f3c2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b" {
		t.Errorf("claude subagent: %+v", s)
	}
	if s := got[".claude/projects/C--work-app/memory/MEMORY.md"]; s.Kind != KindMemory {
		t.Errorf("claude memory: %+v", s)
	}
	if s := got[".codex/sessions/2026/12/06/rollout-2026-12-06T10-00-00-01a24be8-63f7-7162-b579-743bbfbf18d8.jsonl"]; s.Session != "01a24be8-63f7-7162-b579-743bbfbf18d8" || !s.Log {
		t.Errorf("codex session: %+v", s)
	}
	for _, rules := range []string{".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md"} {
		if got[rules].Kind != KindRules {
			t.Errorf("%s: %+v", rules, got[rules])
		}
	}
}

func TestConversationIsCopiedIncrementally(t *testing.T) {
	f := newFixture(t)
	first := `{"type":"user","cwd":"C:\\work\\app","message":{"role":"user","content":"fix the login bug"}}` + "\n"
	p := f.write(claudeLog, first)
	f.run()

	// The agent is in the middle of writing a line: only complete lines are kept.
	second := `{"type":"assistant","message":{"content":"done"}}` + "\n"
	f.write(claudeLog, first+second+`{"type":"user","mess`)
	f.run()
	if got := f.content(p); got != first+second {
		t.Fatalf("partial line kept or line lost:\n%q", got)
	}
	vs, _ := f.s.Versions(p)
	if len(vs) != 2 || len(vs[0].Chunks) != 2 || vs[0].Chunks[0] != vs[1].Chunks[0] {
		t.Fatalf("the second version should reuse the first's bytes and add one piece: %+v", vs)
	}

	full := first + second + `{"type":"user","message":{"content":"thanks"}}` + "\n"
	f.write(claudeLog, full)
	f.run()
	if got := f.content(p); got != full {
		t.Fatalf("after the line was finished:\n%q", got)
	}

	e, err := f.s.File(p)
	if err != nil {
		t.Fatal(err)
	}
	if e.Title != "fix the login bug" || e.Project != `C:\work\app` {
		t.Errorf("title/project: %q %q", e.Title, e.Project)
	}
}

func TestLineLongerThanAPiece(t *testing.T) {
	f := newFixture(t)
	big := `{"type":"user","toolUseResult":"` + strings.Repeat("x", pieceSize+pieceSize/2) + `"}` + "\n"
	body := "{\"n\":1}\n" + big + "{\"n\":2}\n"
	p := f.write(claudeLog, body)
	f.run()
	if got := f.content(p); got != body {
		t.Fatalf("long line: got %d bytes, want %d", len(got), len(body))
	}
	body += big
	f.write(claudeLog, body)
	f.run()
	if got := f.content(p); got != body {
		t.Fatalf("appended long line: got %d bytes, want %d", len(got), len(body))
	}
}

func TestUnchangedFileAddsNoVersion(t *testing.T) {
	f := newFixture(t)
	p := f.write(".claude/projects/C--work-app/memory/MEMORY.md", "- fact\n")
	f.run()
	f.write(".claude/projects/C--work-app/memory/MEMORY.md", "- fact\n") // touched, same content
	if res := f.run(); res.Versions != 0 {
		t.Fatalf("touched file stored again: %+v", res)
	}
	if vs, _ := f.s.Versions(p); len(vs) != 1 {
		t.Fatalf("versions: %d", len(vs))
	}
}

func TestRewrittenLogIsCopiedWhole(t *testing.T) {
	f := newFixture(t)
	p := f.write(claudeLog, "{\"a\":1}\n{\"a\":2}\n")
	f.run()
	f.write(claudeLog, "{\"b\":1}\n{\"b\":2}\n{\"b\":3}\n") // compacted or edited, not appended
	f.run()
	if got := f.content(p); got != "{\"b\":1}\n{\"b\":2}\n{\"b\":3}\n" {
		t.Fatalf("rewrite: %q", got)
	}
	// The earlier state is still restorable.
	vs, _ := f.s.Versions(p)
	old, err := f.s.Content(vs[1])
	if err != nil || string(old) != "{\"a\":1}\n{\"a\":2}\n" {
		t.Fatalf("older version: %q %v", old, err)
	}
}

func TestDeletedConversationIsRestoredByteForByte(t *testing.T) {
	f := newFixture(t)
	var b strings.Builder
	for i := 0; i < 2000; i++ { // large enough to compress, with non-ASCII content
		b.WriteString(`{"type":"assistant","message":{"content":"línea ` + strings.Repeat("ñ", i%17) + `"}}` + "\n")
	}
	log := f.write(claudeLog, b.String())
	part := f.write(".claude/projects/C--work-app/0f3c2a1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b/subagents/agent-1.jsonl", "{\"sub\":true}\n")
	f.run()

	if err := os.RemoveAll(filepath.Join(f.home, ".claude")); err != nil {
		t.Fatal(err)
	}
	res := f.run()
	if res.Missing != 2 {
		t.Fatalf("missing: %+v", res)
	}

	es, err := f.s.Session("0f3c2a1e") // a prefix is enough
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 2 || es[0].Path != log || es[0].MissingSince == 0 {
		t.Fatalf("session entries: %+v", es)
	}
	for _, e := range es {
		r, err := f.s.RestoreFile(e.Source(), RestoreOptions{})
		if err != nil || r.Status != "restored" {
			t.Fatalf("restore %s: %+v %v", e.Path, r, err)
		}
	}
	got, _ := os.ReadFile(log)
	if !bytes.Equal(got, []byte(b.String())) {
		t.Fatal("restored conversation differs from the original")
	}
	if got, _ := os.ReadFile(part); string(got) != "{\"sub\":true}\n" {
		t.Fatalf("restored part: %q", got)
	}
	// Restored files are present again and not backed up a second time.
	if res := f.run(); res.Missing != 0 || res.Versions != 0 {
		t.Fatalf("after restore: %+v", res)
	}
}

func TestRestoreDoesNotOverwriteWithoutForce(t *testing.T) {
	f := newFixture(t)
	p := f.write(".claude/projects/C--work-app/memory/MEMORY.md", "- old fact\n")
	f.run()
	f.write(".claude/projects/C--work-app/memory/MEMORY.md", "- newer, not yet backed up\n")

	e, _ := f.s.File(p)
	if _, err := f.s.RestoreFile(e.Source(), RestoreOptions{}); !errors.Is(err, ErrInTheWay) {
		t.Fatalf("expected ErrInTheWay, got %v", err)
	}
	if got, _ := os.ReadFile(p); string(got) != "- newer, not yet backed up\n" {
		t.Fatal("file overwritten without --force")
	}
	if _, err := f.s.RestoreFile(e.Source(), RestoreOptions{At: time.Now().Add(-time.Minute * 30), Force: true}); err == nil {
		t.Fatal("expected no version before that time")
	}
	r, err := f.s.RestoreFile(e.Source(), RestoreOptions{Force: true})
	if err != nil || r.Status != "restored" {
		t.Fatalf("force: %+v %v", r, err)
	}
	if got, _ := os.ReadFile(p); string(got) != "- old fact\n" {
		t.Fatalf("after force: %q", got)
	}
	// What was replaced was kept first.
	vs, _ := f.s.Versions(p)
	var kept bool
	for _, v := range vs {
		if data, _ := f.s.Content(v); string(data) == "- newer, not yet backed up\n" {
			kept = true
		}
	}
	if !kept {
		t.Fatal("the replaced file was not backed up before the restore")
	}
}

func TestRestoreToAnotherFolder(t *testing.T) {
	f := newFixture(t)
	p := f.write(claudeLog, "{\"x\":1}\n")
	f.run()
	to := filepath.Join(t.TempDir(), "elsewhere")
	e, _ := f.s.File(p)
	r, err := f.s.RestoreFile(e.Source(), RestoreOptions{To: to, Home: f.home})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(to, filepath.FromSlash(claudeLog))
	if r.Path != want {
		t.Fatalf("restored to %s, want %s", r.Path, want)
	}
	if got, _ := os.ReadFile(want); string(got) != "{\"x\":1}\n" {
		t.Fatalf("content %q", got)
	}
}

func TestRestoreOnAnotherMachine(t *testing.T) {
	f := newFixture(t)
	p := f.write(claudeLog, "{\"x\":1}\n")
	f.run()
	// The backup folder was copied to a machine where home is elsewhere.
	newHome := filepath.Join(t.TempDir(), "users", "someone")
	e, _ := f.s.File(p)
	r, err := f.s.RestoreFile(e.Source(), RestoreOptions{Home: newHome})
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(newHome, filepath.FromSlash(claudeLog)); r.Path != want {
		t.Fatalf("restored to %s, want %s", r.Path, want)
	}
	if got, _ := os.ReadFile(r.Path); string(got) != "{\"x\":1}\n" {
		t.Fatalf("content %q", got)
	}
}

func TestDamagedBackupIsDetected(t *testing.T) {
	f := newFixture(t)
	p := f.write(".claude/CLAUDE.md", "be careful\n")
	f.run()
	v, _ := f.s.latest(p)
	obj := f.s.objectPath(v.Chunks[0].Hash)
	if err := os.WriteFile(obj, []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, problems, err := f.s.Verify()
	if err != nil || len(problems) != 1 || problems[0].Path != p {
		t.Fatalf("verify: %+v %v", problems, err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	e, _ := f.s.File(p)
	if _, err := f.s.RestoreFile(e.Source(), RestoreOptions{}); err == nil {
		t.Fatal("restored from a damaged backup")
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a damaged restore left a file behind")
	}
}

func TestPruneKeepsTheNewestVersion(t *testing.T) {
	f := newFixture(t)
	p := f.write(".claude/projects/C--work-app/memory/MEMORY.md", "v1\n")
	f.run()
	f.write(".claude/projects/C--work-app/memory/MEMORY.md", "v2\n")
	f.run()
	f.write(".claude/projects/C--work-app/memory/MEMORY.md", "v3\n")
	f.run()
	// Age everything past the window.
	if _, err := f.s.db.Exec(`UPDATE versions SET at=at-200*86400`); err != nil {
		t.Fatal(err)
	}
	res, err := f.s.Prune(90, time.Now().Add(2*objectGrace))
	if err != nil {
		t.Fatal(err)
	}
	if res.Versions != 2 || res.Objects != 2 {
		t.Fatalf("prune: %+v", res)
	}
	if got := f.content(p); got != "v3\n" {
		t.Fatalf("newest lost: %q", got)
	}
	if _, problems, _ := f.s.Verify(); len(problems) != 0 {
		t.Fatalf("prune broke the backup: %+v", problems)
	}
}

func TestPruneKeepsOneConversationVersionPerDay(t *testing.T) {
	f := newFixture(t)
	body := ""
	for i := 0; i < 4; i++ {
		body += "{\"n\":" + string(rune('0'+i)) + "}\n"
		f.write(claudeLog, body)
		f.run()
	}
	res, err := f.s.Prune(90, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.Versions != 3 {
		t.Fatalf("same-day versions dropped: %+v", res)
	}
	if got := f.content(filepath.Join(f.home, filepath.FromSlash(claudeLog))); got != body {
		t.Fatalf("content after prune: %q", got)
	}
}

func TestCodexTitleAndProject(t *testing.T) {
	m := scanMeta("codex", []byte(`{"type":"session_meta","payload":{"cwd":"/home/u/app"}}
{"type":"response_item","payload":{"type":"message","role":"user","content":[{"text":"<environment_context>x</environment_context>"}]}}
{"type":"response_item","payload":{"type":"message","role":"user","content":[{"text":"add a  retry\nto the client"}]}}
`))
	if m.project != "/home/u/app" || m.title != "add a retry to the client" {
		t.Fatalf("%+v", m)
	}
}
