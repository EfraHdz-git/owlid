package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Chat channels (phase 8, step 1): the hub posts cards to Microsoft Teams
// or Slack channels for the events each channel subscribes to. A channel is
// a notifier, never an authority: cards link to the hub, where people
// decide (high and critical with a passkey, verified on the device).

// ChatChannel is one Teams or Slack channel, as the console shows it.
type ChatChannel struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // teams or slack
	Name        string `json:"name"`
	Host        string `json:"host"`        // the webhook's host; the URL itself is sealed
	Requests    string `json:"requests"`    // lowest risk of requests to post ("" none)
	Findings    string `json:"findings"`    // lowest severity of findings to post ("" none)
	Containment bool   `json:"containment"` // kill switches and resumes
	Weekly      bool   `json:"weekly"`      // the weekly report
	LastAt      int64  `json:"last_at,omitempty"`
	LastError   string `json:"last_error,omitempty"` // "" when the last delivery worked
}

type storedChannel struct {
	ChatChannel
	Sealed string `json:"sealed"` // the webhook URL, sealed with the hub key
}

// chatHosts are the hosts each product's webhooks live on. A channel's URL
// must be https on one of them: the hub never posts to an address an admin
// typed (no reaching internal services through it).
var chatHosts = map[string][]string{
	"teams": {".logic.azure.com", ".powerplatform.com"}, // Teams Workflows (Power Automate)
	"slack": {"hooks.slack.com"},
}

func (s *Server) validChatURL(kind, raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return "", errors.New("the webhook URL is not valid")
	}
	if s.cfg.AllowPrivateWebhooks { // tests post to a local server
		return u.String(), nil
	}
	if u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") { // Power Automate URLs spell out :443
		return "", errors.New("the webhook URL must be https")
	}
	host := strings.ToLower(u.Hostname())
	for _, h := range chatHosts[kind] {
		if host == strings.TrimPrefix(h, ".") || (strings.HasPrefix(h, ".") && strings.HasSuffix(host, h)) {
			return u.String(), nil
		}
	}
	if kind == "teams" {
		return "", errors.New("use a Teams Workflows webhook (a logic.azure.com or powerplatform.com address); Office 365 connectors are being retired")
	}
	return "", errors.New("use a Slack incoming webhook (https://hooks.slack.com/...)")
}

var chatMu sync.Mutex // serializes read-modify-write of the channel list

func (s *Store) chatChannels(ctx context.Context) []storedChannel {
	var cs []storedChannel
	_ = json.Unmarshal([]byte(s.setting(ctx, "chat_channels")), &cs)
	return cs
}

func (s *Store) setChatChannels(ctx context.Context, cs []storedChannel) error {
	data, _ := json.Marshal(cs)
	return s.setSetting(ctx, "chat_channels", string(data))
}

// chatEvent says what a message is about, to match channel subscriptions.
type chatEvent struct {
	kind  string // request, finding, containment, weekly
	level string // risk of a request or severity of a finding
}

func (c ChatChannel) wants(e chatEvent) bool {
	switch e.kind {
	case "request":
		return c.Requests != "" && tierRank[e.level] >= tierRank[c.Requests]
	case "finding":
		return c.Findings != "" && tierRank[e.level] >= tierRank[c.Findings]
	case "containment":
		return c.Containment
	case "weekly":
		return c.Weekly
	}
	return false
}

// postChannels sends m to every channel that wants e, in the background.
func (s *Server) postChannels(ctx context.Context, e chatEvent, m chatMsg) {
	for _, c := range s.store.chatChannels(ctx) {
		if c.wants(e) {
			go func() { _ = s.postChannel(context.WithoutCancel(ctx), c, m) }() // the outcome is recorded on the channel
		}
	}
}

// postChannel delivers one card, retrying transient failures, and records
// the outcome on the channel.
func (s *Server) postChannel(ctx context.Context, c storedChannel, m chatMsg) error {
	target, err := s.signer.Open(c.Sealed, "channel:"+c.ID)
	if err != nil {
		return s.chatResult(ctx, c.ID, errors.New("the webhook URL could not be unsealed"))
	}
	body := slackCard(m)
	if c.Kind == "teams" {
		body = teamsCard(m)
	}
	backoff := 2 * time.Second
	for attempt := 1; ; attempt++ {
		status, err := s.postJSON(ctx, target, body)
		switch {
		case err == nil && status >= 200 && status < 300:
			return s.chatResult(ctx, c.ID, nil)
		case err == nil && status >= 300 && status < 500 && status != http.StatusTooManyRequests: // redirects are not followed: final
			return s.chatResult(ctx, c.ID, fmt.Errorf("the channel refused the message (HTTP %d)", status))
		case attempt == 3:
			if err == nil {
				err = fmt.Errorf("HTTP %d", status)
			}
			return s.chatResult(ctx, c.ID, fmt.Errorf("delivery failed after 3 attempts: %v", err))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 4
	}
}

func (s *Server) postJSON(ctx context.Context, target string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.hooks.Do(req) // public addresses only, no redirects
	if err != nil {
		return 0, err
	}
	_ = res.Body.Close()
	return res.StatusCode, nil
}

// chatResult records a delivery outcome on the channel and returns err.
func (s *Server) chatResult(ctx context.Context, id string, err error) error {
	chatMu.Lock()
	defer chatMu.Unlock()
	cs := s.store.chatChannels(ctx)
	for i := range cs {
		if cs[i].ID == id {
			cs[i].LastAt, cs[i].LastError = s.store.now().Unix(), ""
			if err != nil {
				cs[i].LastError = err.Error()
				s.log.Warn("chat channel delivery failed", "channel", cs[i].Name, "err", err)
			}
		}
	}
	_ = s.store.setChatChannels(ctx, cs)
	return err
}

// --- the events ---

func (s *Server) chatRequest(ctx context.Context, req *Request, owner, device, rule, message, action string) {
	tone := "warning"
	if tierRank[req.Tier] >= tierRank["high"] {
		tone = "attention"
	}
	intent, sees := plainWords(req.Data)
	facts := [][2]string{{"Owlid sees", sees}, {"Requester", owner}, {"Machine", device}, {"Risk", req.Tier}, {"Rule", rule}}
	if intent != "" {
		facts = append([][2]string{{"The agent says", intent}}, facts...)
	}
	text := leadNote(req)
	if ex := leadExplain(req); ex != "" {
		text = "Owlid's assistant: " + ex
	}
	m := chatMsg{Title: "Approval needed: " + message, Tone: tone, Text: text,
		Facts: facts,
		Code:  action, Link: s.cfg.URL + "/r/" + req.ID, LinkLabel: "Open to decide"}
	if qs := questionsOf(req); len(qs) > 0 {
		m.Title, m.Code, m.LinkLabel = owner+"'s agent is asking", "", "Open to answer"
		m.Text = strings.TrimSpace(numbered(qs) + " " + leadNote(req))
	}
	s.postChannels(ctx, chatEvent{"request", req.Tier}, m)
}

func (s *Server) chatFinding(ctx context.Context, f StoredFinding, where string) {
	tone := "warning"
	if tierRank[f.Severity] >= tierRank["high"] {
		tone = "attention"
	}
	m := chatMsg{Title: "Security finding (" + f.Severity + ")", Tone: tone, Text: f.Summary,
		Link: s.cfg.URL + "/console/security?finding=" + f.ID, LinkLabel: "Review in the console"}
	if where != "" {
		m.Facts = [][2]string{{"Where", where}}
	}
	s.postChannels(ctx, chatEvent{"finding", f.Severity}, m)
}

func (s *Server) chatContainment(ctx context.Context, by, what, where, reason string) {
	m := chatMsg{Title: "Agents " + what + " on " + where, Facts: [][2]string{{"By", by}},
		Link: s.cfg.URL + "/console/security", LinkLabel: "Open the console"}
	if what == "stopped" {
		m.Tone, m.Text = "attention", "Every agent action there is denied until it is resumed. Reason: "+reason
	} else {
		m.Tone = "good"
	}
	s.postChannels(ctx, chatEvent{kind: "containment"}, m)
}

func (s *Server) chatWeekly(ctx context.Context, text string) {
	s.postChannels(ctx, chatEvent{kind: "weekly"}, chatMsg{Title: "Owlid weekly report", Text: text,
		Link: s.cfg.URL + "/console/reports", LinkLabel: "Open the report"})
}
