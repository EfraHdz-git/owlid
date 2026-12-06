package backup

import (
	"bytes"
	"encoding/json"
	"strings"
)

// meta is what a conversation says about itself: the folder it ran in and
// a title (the agent's own, else the first request). The folder is the
// first one seen: Claude Code resumes a conversation from where it started.
type meta struct {
	project    string
	title      string
	titleFinal bool // the agent's own title: replaces an earlier one
}

const maxTitle = 120

// scanMeta reads new conversation lines for the working folder and title.
func scanMeta(agent string, data []byte) meta {
	var m meta
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		switch agent {
		case "claude-code":
			claudeMeta(line, &m)
		case "codex":
			codexMeta(line, &m)
		}
	}
	return m
}

func claudeMeta(line []byte, m *meta) {
	if !bytes.Contains(line, []byte(`"cwd"`)) && !bytes.Contains(line, []byte(`"ai-title"`)) {
		return
	}
	var l struct {
		Type    string          `json:"type"`
		Cwd     string          `json:"cwd"`
		AITitle string          `json:"aiTitle"`
		IsMeta  bool            `json:"isMeta"`
		Message json.RawMessage `json:"message"`
	}
	if json.Unmarshal(line, &l) != nil {
		return
	}
	if l.Cwd != "" && m.project == "" {
		m.project = l.Cwd
	}
	switch {
	case l.Type == "ai-title" && l.AITitle != "":
		m.title, m.titleFinal = clip(l.AITitle), true
	case l.Type == "user" && !l.IsMeta && m.title == "":
		var msg struct {
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(l.Message, &msg) == nil {
			var text string
			if json.Unmarshal(msg.Content, &text) == nil && usefulPrompt(text) {
				m.title = clip(text)
			}
		}
	}
}

func codexMeta(line []byte, m *meta) {
	var l struct {
		Type    string `json:"type"`
		Payload struct {
			Type    string `json:"type"`
			Cwd     string `json:"cwd"`
			Role    string `json:"role"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"payload"`
	}
	if json.Unmarshal(line, &l) != nil {
		return
	}
	if l.Type == "session_meta" && l.Payload.Cwd != "" {
		m.project = l.Payload.Cwd
	}
	if l.Type == "response_item" && l.Payload.Type == "message" && l.Payload.Role == "user" && m.title == "" {
		for _, c := range l.Payload.Content {
			if usefulPrompt(c.Text) {
				m.title = clip(c.Text)
				return
			}
		}
	}
}

// usefulPrompt skips what agents inject as the first "user" message
// (environment blocks, instructions, command wrappers).
func usefulPrompt(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && !strings.HasPrefix(s, "<") && !strings.HasPrefix(s, "#") && !strings.HasPrefix(s, "Caveat:")
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxTitle {
		return string(r[:maxTitle-3]) + "..."
	}
	return s
}
