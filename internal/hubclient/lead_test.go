package hubclient

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/audit"
	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/daemon"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
	"github.com/EfraHdz-git/owlid/internal/lead"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

// testJudge allows routine work and denies piping a download into a shell
// or running "mytool"; it records the task it was given.
type testJudge struct {
	mu   sync.Mutex
	task []string
}

func (j *testJudge) Decide(_ context.Context, in lead.Input, _ []string) lead.Verdict {
	j.mu.Lock()
	j.task = append(j.task, in.Task)
	j.mu.Unlock()
	if strings.Contains(in.Action, "| sh") || strings.Contains(in.Action, "mytool") {
		return lead.Verdict{Decision: "deny", Confidence: 0.9, Reason: "runs an unverified script", Model: "test"}
	}
	return lead.Verdict{Decision: "allow", Confidence: 0.95, Reason: "routine", Model: "test"}
}

func (j *testJudge) lastTask() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.task[len(j.task)-1]
}

type leadRig struct {
	e      *hubtest.Env
	admin  *hubtest.Person
	jo     *hubtest.Person
	d      *daemon.Daemon
	c      *Client
	home   string
	judge  *testJudge
	lead   map[string]any
	ctx    context.Context
}

// newLeadRig is a junior's daemon linked to a hub whose lead agent is on.
func newLeadRig(t *testing.T) *leadRig { return newRig(t, "junior", nil) }

// newRig is a daemon with the given profile linked to a hub; before runs
// with the env before the device enrolls (to add people, sign the roster).
func newRig(t *testing.T, profile string, before func(*hubtest.Env)) *leadRig {
	home := t.TempDir()
	t.Setenv(paths.EnvHome, home)
	_ = os.WriteFile(filepath.Join(home, "config.yaml"), []byte("profile: "+profile+"\n"), 0o600)
	j := &testJudge{}
	e := hubtest.NewEnvWith(t, func(c *hub.Config) { c.LeadJudge = j })
	r := &leadRig{e: e, admin: e.Person("ad", "admin"), home: home, judge: j,
		lead: map[string]any{"enabled": true, "model": "us.anthropic.claude-sonnet-5-5", "threshold": 0.8}}
	r.admin.Post("/api/console/lead", r.lead, 200)
	r.jo = e.Person("jo", "junior")
	if before != nil {
		before(e)
	}
	dev := e.Enroll(r.jo)
	c, err := New(&Link{URL: e.Srv.URL, DeviceID: dev.ID, Token: dev.Token, User: dev.User, HubKey: e.KeyB64})
	if err != nil {
		t.Fatal(err)
	}
	tr := e.Srv.Client().Transport
	c.http, c.poll = &http.Client{Transport: tr, Timeout: 15 * time.Second}, &http.Client{Transport: tr, Timeout: 70 * time.Second}
	key, _ := audit.LoadOrCreateKey(filepath.Join(home, "device.key"))
	store, _ := audit.Open(filepath.Join(home, "audit.db"), key)
	t.Cleanup(func() { _ = store.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r.d = daemon.New(store, log)
	r.d.EnableApprovals(approval.NewManager(c), "hub", 3*time.Second, "") // as the daemon wires it
	r.d.SetHub(c)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c.OnControls(r.d.ApplyControls) // as the daemon wires it
	go c.Run(ctx, log, r.d.ResolveFromHub)
	r.c, r.ctx = c, ctx
	return r
}

func (r *leadRig) call(cmd, transcript string) event.Decision {
	now := time.Now()
	return r.d.Decide(r.ctx, &event.ToolCall{ID: event.NewID(now), Time: now, Agent: event.AgentClaudeCode, SessionID: "s1", Cwd: r.home,
		Tool: "Bash", Kind: event.KindShell, Normalized: event.Normalized{Command: cmd}, Transcript: transcript})
}

// The lead agent settles a medium-risk escalation for a waiting agent; a
// high-risk one still needs a person, even with the same verdict.
func TestLeadAgentSettlesForTheDevice(t *testing.T) {
	r := newLeadRig(t)
	if dec := r.call("npm install zod", ""); dec.Outcome != event.OutcomeAllow || dec.DecidedBy != event.DecidedByLeadAgent {
		t.Fatalf("medium risk settled by the lead agent: %+v", dec)
	}
	if dec := r.call("git push --force origin main", ""); dec.Outcome == event.OutcomeAllow {
		t.Fatalf("high risk must wait for a person's passkey: %+v", dec)
	}
	// Away, an escalation with no approvers goes to the hub too; a lead-agent
	// deny is recorded as the lead agent's, never as a person's.
	if err := r.d.SetMode(config.ModeAway); err != nil {
		t.Fatal(err)
	}
	dec := r.call("mytool deploy --all", "")
	if dec.Outcome != event.OutcomeDeny || dec.DecidedBy != event.DecidedByLeadAgent || strings.Contains(dec.Reason, "user") {
		t.Fatalf("away deny by the lead agent: %+v", dec)
	}
}

// The developer's latest request goes with an escalation only when the
// company turned task context on, redacted; otherwise it never leaves.
func TestTaskContextOnlyWhenTheCompanyAsks(t *testing.T) {
	r := newLeadRig(t)
	transcript := filepath.Join(r.home, "session.jsonl")
	_ = os.WriteFile(transcript, []byte(`{"type":"user","message":{"content":"add zod for validation, token ghp_abcdefghijklmnopqrstuvwxyz1234"}}`+"\n"), 0o600)

	r.call("npm install zod", transcript)
	if got := r.judge.lastTask(); got != "" {
		t.Fatalf("task context is off: the hub must not get the request: %q", got)
	}
	if r.c.SharesTask() {
		t.Fatal("status must say off")
	}

	r.lead["task_context"] = true
	r.admin.Post("/api/console/lead", r.lead, 200)
	r.c.settings.mu.Lock()
	r.c.settings.at = time.Time{} // the next escalation asks the hub again (normally within a minute)
	r.c.settings.mu.Unlock()
	r.call("npm install zod", transcript)
	got := r.judge.lastTask()
	if !strings.HasPrefix(got, "add zod for validation") || strings.Contains(got, "ghp_abc") {
		t.Fatalf("task shared, redacted: %q", got)
	}
	if !r.c.SharesTask() {
		t.Fatal("status must say on")
	}
}

// A question asked while away reaches the hub; the device accepts only
// answers among the agent's own options, and the agent gets them.
func TestQuestionAnsweredRemotely(t *testing.T) {
	r := newLeadRig(t)
	if err := r.d.SetMode(config.ModeAway); err != nil {
		t.Fatal(err)
	}
	id := event.NewID(time.Now())
	done := make(chan event.Decision, 1)
	go func() {
		done <- r.d.Decide(r.ctx, &event.ToolCall{ID: id, Time: time.Now(), Agent: event.AgentClaudeCode, SessionID: "s1", Cwd: r.home,
			Tool: "AskUserQuestion", Kind: event.KindQuestion,
			Normalized: event.Normalized{Questions: []event.Question{{Question: "Which framework?", Options: []string{"React", "Vue"}}}}})
	}()
	r.jo.WaitForOpen(id)
	// A decision with an answer the agent did not offer is refused here,
	// whoever signed it.
	if err := r.d.ResolveFromHub(hub.Decision{RequestID: id, Approved: true, By: "ad", Via: hub.ViaWeb,
		Answers: map[string]string{"Which framework?": "rm -rf /"}}); err == nil {
		t.Fatal("an answer outside the options was accepted")
	}
	r.jo.Post("/api/requests/"+id+"/answer", map[string]any{"answers": map[string]string{"Which framework?": "Vue"}}, 200)
	dec := <-done
	if dec.Outcome != event.OutcomeAllow || dec.Answers["Which framework?"] != "Vue" || dec.DecidedBy != event.DecidedByHuman("hub:jo") {
		t.Fatalf("answered decision: %+v", dec)
	}
}
