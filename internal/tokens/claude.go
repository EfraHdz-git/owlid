package tokens

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
)

// Lines reads complete lines from r and calls fn with each; a final line
// without a newline is left for the next read (the agent may be writing
// it). It returns how many bytes were consumed.
func Lines(r io.Reader, fn func(line []byte)) (int64, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	var n int64
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				return n, nil // an unfinished line is read again next time
			}
			return n, err
		}
		n += int64(len(line))
		fn(line)
	}
}

type claudeLine struct {
	Type      string `json:"type"`
	SessionID string `json:"sessionId"`
	Cwd       string `json:"cwd"`
	Timestamp string `json:"timestamp"`
	Message   struct {
		ID    string `json:"id"`
		Model string `json:"model"`
		Usage *struct {
			Input         int64 `json:"input_tokens"`
			CacheCreation int64 `json:"cache_creation_input_tokens"`
			CacheRead     int64 `json:"cache_read_input_tokens"`
			Output        int64 `json:"output_tokens"`
			OutputDetails struct {
				Thinking int64 `json:"thinking_tokens"`
			} `json:"output_tokens_details"`
			Creation *struct {
				FiveMin int64 `json:"ephemeral_5m_input_tokens"`
				OneHour int64 `json:"ephemeral_1h_input_tokens"`
			} `json:"cache_creation"`
		} `json:"usage"`
	} `json:"message"`
}

var usageKey = []byte(`"usage"`)

// ParseClaude reads a Claude Code transcript (or a subagent's) and calls
// emit for each model call. Claude Code writes one response as several
// lines with the same message id; callers keep each id once.
func ParseClaude(r io.Reader, emit func(Call)) (int64, error) {
	return Lines(r, func(line []byte) {
		if !bytes.Contains(line, usageKey) {
			return
		}
		var l claudeLine
		if json.Unmarshal(line, &l) != nil || l.Type != "assistant" || l.Message.Usage == nil || l.Message.ID == "" {
			return
		}
		u := l.Message.Usage
		c := Call{Agent: "claude-code", ID: l.Message.ID, Session: l.SessionID, Project: l.Cwd,
			Model: NormalizeModel(l.Message.Model), Input: u.Input, CacheRead: u.CacheRead,
			Output: u.Output, Reasoning: u.OutputDetails.Thinking}
		c.Time, _ = time.Parse(time.RFC3339Nano, l.Timestamp)
		if u.Creation != nil && u.Creation.FiveMin+u.Creation.OneHour == u.CacheCreation {
			c.CacheWrite5m, c.CacheWrite1h = u.Creation.FiveMin, u.Creation.OneHour
		} else {
			c.CacheWrite5m = u.CacheCreation // no breakdown: the default 5-minute cache
		}
		if c.Total() == 0 || c.Model == "<synthetic>" {
			return // local placeholders (errors, interruptions), not billed
		}
		emit(c)
	})
}
