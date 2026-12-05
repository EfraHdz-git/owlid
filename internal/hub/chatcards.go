package hub

import (
	"encoding/json"
	"strings"
)

// Chat cards for Microsoft Teams and Slack (phase 8). A card mixes text
// Owlid wrote (titles, labels) with text that came from agents (commands,
// findings' summaries, reasons). Agent text is always rendered literally:
// Teams TextRun inside a RichTextBlock (no markdown), Slack plain_text and
// rich_text (no mrkdwn, links or mentions), so an injected action cannot
// become a link, a mention or an @channel in the company's channel.

// chatMsg is one message, independent of the product.
type chatMsg struct {
	Title     string      // written by Owlid
	Tone      string      // attention, warning, good, or "" (neutral)
	Text      string      // may come from agents: rendered literally
	Facts     [][2]string // label (Owlid), value (may come from agents)
	Code      string      // an agent's action: literal, monospace
	Link      string      // a hub page
	LinkLabel string
}

const (
	chatTextMax = 2900 // under Slack's 3,000-character text limit
	chatCodeMax = 1500
)

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-3]) + "..."
}

// teamsCard is a Teams Workflows webhook body: a message with one Adaptive Card.
func teamsCard(m chatMsg) []byte {
	run := func(text string, extra map[string]any) map[string]any {
		r := map[string]any{"type": "TextRun", "text": text}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	rich := func(inlines ...map[string]any) map[string]any {
		return map[string]any{"type": "RichTextBlock", "inlines": inlines}
	}
	color := map[string]string{"attention": "Attention", "warning": "Warning", "good": "Good"}[m.Tone]
	title := map[string]any{"size": "Medium", "weight": "Bolder"}
	if color != "" {
		title["color"] = color
	}
	body := []any{rich(run(clipRunes(m.Title, 200), title))}
	if m.Text != "" {
		body = append(body, rich(run(clipRunes(m.Text, chatTextMax), nil)))
	}
	for _, f := range m.Facts {
		body = append(body, rich(run(f[0]+": ", map[string]any{"weight": "Bolder"}), run(clipRunes(f[1], 300), nil)))
	}
	if m.Code != "" {
		body = append(body, map[string]any{"type": "Container", "style": "emphasis",
			"items": []any{rich(run(clipRunes(m.Code, chatCodeMax), map[string]any{"fontType": "Monospace"}))}})
	}
	card := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
	if m.Link != "" {
		card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": m.LinkLabel, "url": m.Link}}
	}
	out, _ := json.Marshal(map[string]any{"type": "message", "attachments": []any{
		map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}})
	return out
}

// slackEscape escapes the three characters Slack treats as control
// sequences in the fallback text (<!channel>, <@user>, <url|label>).
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// slackCard is a Slack incoming-webhook body with Block Kit blocks.
func slackCard(m chatMsg) []byte {
	plain := func(s string, n int) map[string]any {
		return map[string]any{"type": "plain_text", "text": clipRunes(s, n), "emoji": false}
	}
	blocks := []any{map[string]any{"type": "header", "text": plain(m.Title, 150)}}
	if m.Text != "" {
		blocks = append(blocks, map[string]any{"type": "section", "text": plain(m.Text, chatTextMax)})
	}
	if len(m.Facts) > 0 {
		var fields []any
		for _, f := range m.Facts[:min(len(m.Facts), 10)] {
			fields = append(fields, plain(f[0]+": "+f[1], 300))
		}
		blocks = append(blocks, map[string]any{"type": "section", "fields": fields})
	}
	if m.Code != "" {
		blocks = append(blocks, map[string]any{"type": "rich_text", "elements": []any{map[string]any{
			"type": "rich_text_preformatted", "elements": []any{map[string]any{"type": "text", "text": clipRunes(m.Code, chatCodeMax)}}}}})
	}
	if m.Link != "" {
		blocks = append(blocks, map[string]any{"type": "actions", "elements": []any{map[string]any{
			"type": "button", "text": plain(m.LinkLabel, 75), "url": m.Link}}})
	}
	fallback := m.Title
	if m.Text != "" {
		fallback += ": " + m.Text
	}
	out, _ := json.Marshal(map[string]any{"text": slackEscape(clipRunes(fallback, chatTextMax)), "blocks": blocks})
	return out
}
