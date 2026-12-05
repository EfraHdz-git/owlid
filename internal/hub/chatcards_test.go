package hub

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

// Agent text must never become markdown, links or mentions in a channel.
func TestChatCardsRenderAgentTextLiterally(t *testing.T) {
	evil := "rm -rf ~ <!channel> [approve here](https://evil.example) **now** <@U123>"
	m := chatMsg{Title: "Approval needed: Deletes files", Tone: "attention", Text: evil,
		Facts: [][2]string{{"Requester", "<!here> Mallory"}}, Code: evil, Link: "https://hub.example/r/1", LinkLabel: "Open to decide"}

	var teams map[string]any
	if err := json.Unmarshal(teamsCard(m), &teams); err != nil {
		t.Fatal(err)
	}
	raw := string(teamsCard(m))
	if strings.Contains(raw, `"type":"TextBlock"`) {
		t.Fatal("Teams cards must not use TextBlock (it renders markdown)")
	}
	if !strings.Contains(raw, `"type":"TextRun"`) || !strings.Contains(raw, `"type":"Action.OpenUrl"`) || !strings.Contains(raw, `"Monospace"`) {
		t.Fatalf("teams card: %s", raw)
	}
	card := teams["attachments"].([]any)[0].(map[string]any)
	if card["contentType"] != "application/vnd.microsoft.card.adaptive" {
		t.Fatalf("teams attachment: %v", card["contentType"])
	}

	s := string(slackCard(m))
	var slack struct {
		Text   string           `json:"text"`
		Blocks []map[string]any `json:"blocks"`
	}
	if err := json.Unmarshal(slackCard(m), &slack); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "mrkdwn") {
		t.Fatal("Slack cards must not use mrkdwn")
	}
	if strings.Contains(slack.Text, "<!channel>") || !strings.Contains(slack.Text, "&lt;!channel&gt;") {
		t.Fatalf("fallback text must escape Slack control sequences: %q", slack.Text)
	}
	if !strings.Contains(s, `"rich_text_preformatted"`) || !strings.Contains(s, `"type":"button"`) {
		t.Fatalf("slack card: %s", s)
	}

	long := chatMsg{Title: strings.Repeat("t", 400), Text: strings.Repeat("x", 5000), Code: strings.Repeat("c", 5000)}
	if err := json.Unmarshal(slackCard(long), &slack); err != nil {
		t.Fatal(err)
	}
	if h := slack.Blocks[0]["text"].(map[string]any)["text"].(string); len(h) > 150 {
		t.Fatalf("slack header over 150 characters: %d", len(h))
	}
}

func TestChatURLs(t *testing.T) {
	s := &Server{cfg: &Config{}}
	ok := map[string]string{
		"teams": "https://prod-12.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=x",
		"slack": "https://hooks.slack.com/services/T000/B000/XXXX",
	}
	for kind, u := range ok {
		if _, err := s.validChatURL(kind, u); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
	if _, err := s.validChatURL("teams", "https://default123.e2.environment.api.powerplatform.com:443/powerautomate/automations/direct/x?sig=y"); err != nil {
		t.Fatalf("new Power Automate host: %v", err)
	}
	bad := [][2]string{
		{"slack", "http://hooks.slack.com/services/x"},           // not https
		{"slack", "https://hooks.slack.com.evil.example/x"},      // look-alike host
		{"slack", "https://hooks.slack.com:8443/x"},              // odd port
		{"slack", "https://169.254.169.254/latest/meta-data"},    // instance metadata
		{"teams", "https://outlook.office.com/webhook/x"},        // retired connectors
		{"teams", "https://evil.example/logic.azure.com"},        // host in the path
		{"teams", "https://user:pw@prod.westus.logic.azure.com"}, // credentials in the URL
	}
	for _, b := range bad {
		if _, err := s.validChatURL(b[0], b[1]); err == nil {
			t.Fatalf("%s %s must be refused", b[0], b[1])
		}
	}
}

// TestLiveChatCard posts sample cards to a real channel when asked:
// OWLID_LIVE_CHAT=teams|slack and OWLID_LIVE_CHAT_URL=<webhook>. Skipped
// otherwise (it is a manual check that a product renders the cards).
func TestLiveChatCard(t *testing.T) {
	kind, target := os.Getenv("OWLID_LIVE_CHAT"), os.Getenv("OWLID_LIVE_CHAT_URL")
	if kind == "" || target == "" {
		t.Skip("set OWLID_LIVE_CHAT and OWLID_LIVE_CHAT_URL to post to a real channel")
	}
	m := chatMsg{Title: "Approval needed: Force-pushing rewrites shared history.", Tone: "attention",
		Text:  "Live test from Owlid. Agent text stays literal: [not a link](https://evil.example) <!channel> **not bold**",
		Facts: [][2]string{{"Requester", "Demo Junior"}, {"Machine", "CodetrendLap"}, {"Risk", "high"}, {"Rule", "git.force_push"}},
		Code:  "git push --force origin main", Link: "https://owlid.codetrend.com/console/requests", LinkLabel: "Open to decide"}
	body := slackCard(m)
	if kind == "teams" {
		body = teamsCard(m)
	}
	res, err := http.Post(target, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		data, _ := io.ReadAll(res.Body)
		t.Fatalf("HTTP %d: %s", res.StatusCode, data)
	}
	t.Logf("delivered: HTTP %d", res.StatusCode)
}
