package tokens

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// CodexState is what a Codex session file has said so far (session, folder,
// current model); kept between reads of a growing file.
type CodexState struct {
	Session string `json:"session"`
	Project string `json:"project"`
	Model   string `json:"model"`
}

type codexUsage struct {
	Input      int64 `json:"input_tokens"`
	Cached     int64 `json:"cached_input_tokens"`
	CacheWrite int64 `json:"cache_write_input_tokens"`
	Output     int64 `json:"output_tokens"`
	Reasoning  int64 `json:"reasoning_output_tokens"`
}

type codexLine struct {
	Timestamp string          `json:"timestamp"`
	Type      string          `json:"type"`
	Payload   json.RawMessage `json:"payload"`
}

type codexPayload struct {
	Type       string      `json:"type"`
	ID         string      `json:"id"`
	Cwd        string      `json:"cwd"`
	Model      string      `json:"model"`
	SessionID  string      `json:"session_id"`
	ResponseID string      `json:"response_id"`
	Usage      *codexUsage `json:"usage"`
	Info       *struct {
		Total codexUsage `json:"total_token_usage"`
		Last  codexUsage `json:"last_token_usage"`
	} `json:"info"`
}

// TokenCountPrefix marks calls derived from Codex's running totals, used
// only for sessions written by versions without per-response records.
const TokenCountPrefix = "tc:"

var codexKeys = [][]byte{[]byte(`"session_meta"`), []byte(`"turn_context"`), []byte(`"token_usage_record"`), []byte(`"token_count"`)}

// ParseCodex reads a Codex session file. Per-response records
// (token_usage_record) are used when present; older versions only write
// running totals (token_count), from which each call is the step between
// two totals. Input tokens exclude cached ones, as for Claude.
func ParseCodex(r io.Reader, st *CodexState, emit func(Call)) (int64, error) {
	return Lines(r, func(line []byte) {
		hit := false
		for _, k := range codexKeys {
			if bytes.Contains(line, k) {
				hit = true
				break
			}
		}
		if !hit {
			return
		}
		var l codexLine
		var p codexPayload
		if json.Unmarshal(line, &l) != nil || json.Unmarshal(l.Payload, &p) != nil {
			return
		}
		at, _ := time.Parse(time.RFC3339Nano, l.Timestamp)
		switch {
		case l.Type == "session_meta":
			st.Session, st.Project = p.ID, p.Cwd
		case l.Type == "turn_context":
			if p.Model != "" {
				st.Model = NormalizeModel(p.Model)
			}
			if p.Cwd != "" {
				st.Project = p.Cwd
			}
		case l.Type == "token_usage_record" && p.Usage != nil && p.ResponseID != "":
			model := st.Model
			if p.Model != "" {
				model = NormalizeModel(p.Model)
			}
			session := st.Session
			if p.SessionID != "" {
				session = p.SessionID
			}
			emitCodex(emit, p.ResponseID, session, st.Project, model, at, *p.Usage)
		case p.Type == "token_count" && p.Info != nil && p.Info.Last.Input+p.Info.Last.Output > 0:
			// The running total identifies the step, so a repeated event counts once.
			id := fmt.Sprintf("%s%s:%d:%d", TokenCountPrefix, st.Session, p.Info.Total.Input, p.Info.Total.Output)
			emitCodex(emit, id, st.Session, st.Project, st.Model, at, p.Info.Last)
		}
	})
}

func emitCodex(emit func(Call), id, session, project, model string, at time.Time, u codexUsage) {
	uncached := u.Input - u.Cached - u.CacheWrite
	if uncached < 0 {
		uncached = 0
	}
	emit(Call{Agent: "codex", ID: id, Session: session, Project: project, Model: model, Time: at,
		Input: uncached, CacheRead: u.Cached, CacheWrite5m: u.CacheWrite, Output: u.Output, Reasoning: u.Reasoning})
}
