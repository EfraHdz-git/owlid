package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/config"
)

// WhatsApp notifies through the WhatsApp Business Cloud API using an
// approved message template. Replies (quick-reply buttons) are delivered to
// the number's webhook, which the hub owns; until then this channel only
// notifies.
type WhatsApp struct {
	cfg     config.WhatsApp
	client  *http.Client
	machine string
	// ReviewURL, when set, links a request to the page where it is decided
	// (the hub's /r/<id>); without it the message says what to run.
	ReviewURL func(id string) string
}

// NewWhatsApp returns a WhatsApp notifier with defaults filled in.
func NewWhatsApp(cfg config.WhatsApp, machine string) *WhatsApp {
	if cfg.Language == "" {
		cfg.Language = "en_US"
	}
	if cfg.APIVersion == "" {
		cfg.APIVersion = "v21.0"
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://graph.facebook.com"
	}
	if len(cfg.Params) == 0 {
		cfg.Params = []string{"{title}", "{summary}"}
	}
	return &WhatsApp{cfg: cfg, client: &http.Client{Timeout: 15 * time.Second}, machine: machine}
}

// Notify sends the request summary to every recipient. It succeeds when at
// least one recipient accepted the message.
func (w *WhatsApp) Notify(ctx context.Context, r approval.Request) error {
	decide := "To approve, run on " + w.machine + ": owlid approve " + r.ID
	if w.ReviewURL != nil {
		decide = "Open to decide: " + w.ReviewURL(r.ID)
	}
	summary := PhoneLine(r, w.machine, decide)
	return w.sendAll(ctx, fmt.Sprintf("Owlid approval needed (%s)", r.Hit.Tier), summary)
}

// Message sends a title and a one-line summary through the template (the
// hub uses it to reach approvers with a link to the passkey page).
func (w *WhatsApp) Message(ctx context.Context, title, summary string) error {
	return w.sendAll(ctx, title, summary)
}

// Test sends a plain notification through the template.
func (w *WhatsApp) Test(ctx context.Context) error {
	return w.sendAll(ctx, "Owlid", "Notifications from Owlid on "+w.machine+" will arrive here")
}

func (w *WhatsApp) sendAll(ctx context.Context, title, summary string) error {
	var errs []error
	sent := 0
	for _, to := range w.cfg.To {
		if err := w.send(ctx, to, title, summary); err != nil {
			errs = append(errs, fmt.Errorf("whatsapp to %s: %w", maskNumber(to), err))
			continue
		}
		sent++
	}
	if sent > 0 {
		return nil
	}
	return errors.Join(errs...)
}

type waParam struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func (w *WhatsApp) send(ctx context.Context, to, title, summary string) error {
	params := make([]waParam, len(w.cfg.Params))
	for i, p := range w.cfg.Params {
		v := strings.NewReplacer("{title}", title, "{summary}", summary).Replace(p)
		params[i] = waParam{Type: "text", Text: templateSafe(v)}
	}
	body, err := json.Marshal(map[string]any{
		"messaging_product": "whatsapp",
		"to":                to,
		"type":              "template",
		"template": map[string]any{
			"name":       w.cfg.Template,
			"language":   map[string]string{"code": w.cfg.Language},
			"components": []any{map[string]any{"type": "body", "parameters": params}},
		},
	})
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/%s/%s/messages", strings.TrimRight(w.cfg.BaseURL, "/"), w.cfg.APIVersion, w.cfg.PhoneNumberID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+w.cfg.Token)
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("%s: %s", resp.Status, metaError(detail))
	}
	return nil
}

var multiSpace = regexp.MustCompile(`[ \t]{4,}`)

// templateSafe enforces WhatsApp's template parameter rules: no newlines or
// tabs, no runs of four or more spaces, at most 1024 characters.
func templateSafe(s string) string {
	s = strings.NewReplacer("\r\n", " | ", "\n", " | ", "\t", " ").Replace(s)
	s = multiSpace.ReplaceAllString(s, " ")
	if len(s) > 1024 {
		s = s[:1021] + "..."
	}
	return s
}

// metaError extracts Graph API error text without echoing request data.
func metaError(body []byte) string {
	var e struct {
		Error struct {
			Message string `json:"message"`
			Code    int    `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error.Message != "" {
		return fmt.Sprintf("%s (code %d)", e.Error.Message, e.Error.Code)
	}
	return "unexpected response"
}

func maskNumber(n string) string {
	if len(n) <= 4 {
		return "****"
	}
	return strings.Repeat("*", len(n)-4) + n[len(n)-4:]
}
