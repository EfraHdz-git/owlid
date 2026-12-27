package hub

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/notify"
)

// Buttons configures two-way WhatsApp approvals (hub.yaml whatsapp_buttons).
// Meta delivers button taps only to the webhook of the app that owns the
// number, which forwards replies whose payload starts with "owlid:" to
// POST /whatsapp/v1/relay, signed with RelaySecret.
type Buttons struct {
	TemplateQuick  string `yaml:"template_quick"`  // Approve / Deny / Review (low and medium risk)
	TemplateReview string `yaml:"template_review"` // Review and decide (passkey) / Deny (high and critical)
	// TemplateQuestion answers a single question from WhatsApp: body
	// {{1}} who asks, {{2}} the question with numbered options; quick
	// replies "1" to "4". Optional: without it the message lists the
	// options and links to the answer page.
	TemplateQuestion string `yaml:"template_question"`
	Language         string `yaml:"language"`
	RelaySecret      string `yaml:"relay_secret"`
}

// buttonTier reports whether a button tap may approve at this tier. Denying
// is always allowed; high and critical approvals need a passkey.
func buttonTier(tier string) bool {
	return tier == string(event.TierLow) || tier == string(event.TierMedium)
}

// waClient sends WhatsApp Cloud API messages with buttons.
type waClient struct {
	token, phoneID, base string
	http                 *http.Client
}

func (s *Server) whatsAppClient() *waClient {
	c := s.cfg.WhatsApp
	if c == nil || c.Token == "" || c.PhoneNumberID == "" {
		return nil
	}
	base, ver := c.BaseURL, c.APIVersion
	if base == "" {
		base = "https://graph.facebook.com"
	}
	if ver == "" {
		ver = "v21.0"
	}
	return &waClient{token: c.Token, phoneID: c.PhoneNumberID, base: base + "/" + ver, http: &http.Client{Timeout: 15 * time.Second}}
}

func (w *waClient) send(ctx context.Context, msg map[string]any) error {
	msg["messaging_product"] = "whatsapp"
	data, _ := json.Marshal(msg)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.base+"/"+w.phoneID+"/messages", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+w.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := w.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("whatsapp %d: %s", res.StatusCode, body)
	}
	return nil
}

// text sends a session message (valid within 24 h of the person's last message).
func (w *waClient) text(ctx context.Context, to, body string) error {
	return w.send(ctx, map[string]any{"to": to, "type": "text", "text": map[string]string{"body": body}})
}

// samePhone compares numbers as WhatsApp reports them: Mexican mobiles
// arrive as 521XXXXXXXXXX for a stored 52XXXXXXXXXX.
func samePhone(a, b string) bool { return a != "" && normPhone(a) == normPhone(b) }

// notifyApprovers announces a request on the channels the company chose
// (console Notifications): the company webhook once, then for everyone who
// may decide their Claude routine, their assistants' MCP Events, and WhatsApp:
// with Approve/Deny buttons for low and medium risk, or a passkey review
// link for high and critical. Without button templates it falls back to
// the plain notification template with a link.
func (s *Server) notifyApprovers(ctx context.Context, req *Request) {
	s.notifyPeople(ctx, req, nil, true)
}

// notifyPeople tells the people who may decide req (its first wave until the
// fallback has run, see fallback.go), except those in skip (user ids: a
// digest, or already told). The company webhook hears when webhook is set.
func (s *Server) notifyPeople(ctx context.Context, req *Request, skip map[string]bool, webhook bool) {
	users, err := s.store.Users(ctx)
	if err != nil {
		return
	}
	var ar approval.Request
	_ = json.Unmarshal(req.Data, &ar)
	device := s.deviceName(ctx, req)
	owner := req.OwnerID
	if o, err := s.store.User(ctx, req.OwnerID); err == nil {
		owner = o.Display
	}
	action := templateParam(fmt.Sprintf("%s (rule %s, %s risk).%s", rawAction(ar), ar.Hit.RuleID, req.Tier, leadNote(req)), 400)
	who := owner + " on " + device
	wa, b := s.whatsAppClient(), s.cfg.Buttons
	ns := s.store.Notifications(ctx)
	if webhook {
		s.sendWebhook(ctx, ns.Webhook, req, owner, device)
		s.chatRequest(ctx, req, owner, device, ar.Hit.RuleID, ar.Hit.Message, rawAction(ar))
	}
	wave := s.firstWave(ctx, req, users)
	for _, u := range users {
		if MayDecide(u, req) != nil || skip[u.ID] || !wave[u.ID] {
			continue
		}
		if ns.Claude {
			s.fireClaude(ctx, u, req, who, action)
		}
		if ns.Events {
			s.publishApproval(ctx, u, req, owner, device)
		}
		if !ns.WhatsApp || u.Phone == "" || s.cfg.WhatsApp == nil {
			continue
		}
		question := len(questionsOf(req)) > 0 // answered with option buttons or on its page: Approve/Deny do not fit
		if q, ok := buttonQuestion(req); ok && wa != nil && b != nil && b.TemplateQuestion != "" {
			if err := wa.send(ctx, s.questionTemplate(u, req, who, q)); err == nil {
				continue
			} else {
				s.log.Warn("whatsapp question template failed; sending the plain notification", "user", u.Name, "err", err)
			}
		}
		if !question && wa != nil && b != nil && b.TemplateQuick != "" && b.TemplateReview != "" {
			err := wa.send(ctx, s.approvalTemplate(u, req, who, phoneText(ar, req, device, "")))
			if err == nil {
				continue
			}
			// e.g. the button template is not approved yet: send the plain link instead.
			s.log.Warn("whatsapp button template failed; sending the plain notification", "user", u.Name, "err", err)
		}
		cfg := *s.cfg.WhatsApp
		cfg.To = []string{u.Phone}
		title, summary := "Owlid approval needed ("+req.Tier+")", reminderNote(req)+phoneText(ar, req, device, "Open to decide: "+s.cfg.URL+"/r/"+req.ID)
		if question {
			title, summary = "Owlid: your agent is asking", reminderNote(req)+who+": "+templateParam(numbered(questionsOf(req)), 600)+" Answer it: "+s.cfg.URL+"/r/"+req.ID
		}
		if err := notify.NewWhatsApp(cfg, device).Message(ctx, title, summary); err != nil {
			s.log.Error("whatsapp notify failed", "user", u.Name, "err", err)
		}
	}
}

// approvalTemplate builds the button message for one approver. Every
// payload carries a MAC over (action, request, phone): a forwarded message
// tapped on another phone, or an edited payload, is refused.
func (s *Server) approvalTemplate(u *User, req *Request, who, action string) map[string]any {
	b := s.cfg.Buttons
	lang := b.Language
	if lang == "" {
		lang = "en_US"
	}
	payload := func(act string) map[string]any {
		return map[string]any{"type": "payload", "payload": s.signer.ButtonPayload(act, req.ID, u.Phone)}
	}
	body := map[string]any{"type": "body", "parameters": []map[string]any{{"type": "text", "text": who}, {"type": "text", "text": templateParam(reminderNote(req)+action, 400)}}}
	url := func(i int) map[string]any {
		return map[string]any{"type": "button", "sub_type": "url", "index": fmt.Sprint(i), "parameters": []map[string]any{{"type": "text", "text": req.ID}}}
	}
	quick := func(i int, act string) map[string]any {
		return map[string]any{"type": "button", "sub_type": "quick_reply", "index": fmt.Sprint(i), "parameters": []map[string]any{payload(act)}}
	}
	name, comps := b.TemplateReview, []map[string]any{body, url(0), quick(1, "deny")}
	if buttonTier(req.Tier) {
		name, comps = b.TemplateQuick, []map[string]any{body, quick(0, "approve"), quick(1, "deny"), url(2)}
	}
	return map[string]any{"to": u.Phone, "type": "template",
		"template": map[string]any{"name": name, "language": map[string]string{"code": lang}, "components": comps}}
}

// phoneText is a request for a phone: the lead agent's plain explanation
// when it gave one, otherwise Owlid's own plain line.
func phoneText(ar approval.Request, req *Request, device, decide string) string {
	if ex := leadExplain(req); ex != "" {
		return notify.PhoneExplained(ar, device, ex, decide)
	}
	return notify.PhoneLine(ar, device, decide)
}

func (s *Server) deviceName(ctx context.Context, req *Request) string {
	if ds, err := s.store.Devices(ctx, req.OwnerID); err == nil {
		for _, d := range ds {
			if d.ID == req.DeviceID {
				return d.Name
			}
		}
	}
	return "a device"
}

// truncate shortens s to at most n bytes without splitting a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// templateParam is text for a WhatsApp template parameter, which may not
// contain newlines, tabs or runs of spaces (Meta refuses the message): a
// multi-line command or question is put on one line.
func templateParam(s string, n int) string {
	return truncate(strings.Join(strings.Fields(s), " "), n)
}

type relayed struct {
	From      string `json:"from"`
	Payload   string `json:"payload"`
	MessageID string `json:"message_id"`
}

// whatsappRelay receives button taps forwarded by the number's webhook.
// Trust is layered: the relay's HMAC, then the hub's own MAC in the
// payload (bound to the approver's phone), the sender's phone, the
// separation of duties, and the tier (buttons approve low/medium only).
func (s *Server) whatsappRelay(w http.ResponseWriter, r *http.Request) {
	b := s.cfg.Buttons
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil || b == nil || b.RelaySecret == "" {
		fail(w, http.StatusNotFound, "relay disabled")
		return
	}
	mac := hmac.New(sha256.New, []byte(b.RelaySecret))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(r.Header.Get("X-Owlid-Relay-Signature"))) {
		fail(w, http.StatusUnauthorized, "bad relay signature")
		return
	}
	var in struct {
		Replies []relayed `json:"replies"`
	}
	if json.Unmarshal(body, &in) != nil {
		fail(w, http.StatusBadRequest, "bad body")
		return
	}
	for _, rep := range in.Replies {
		if !s.store.firstRelay(r.Context(), rep.MessageID) {
			s.log.Info("whatsapp relay: repeated message ignored", "message_id", rep.MessageID)
			continue
		}
		msg, err := s.applyButton(r.Context(), rep)
		if err != nil {
			s.log.Warn("whatsapp button refused", "from", rep.From, "err", err)
			msg = "Owlid: " + err.Error()
		}
		if wa := s.whatsAppClient(); wa != nil {
			_ = wa.text(context.WithoutCancel(r.Context()), rep.From, msg)
		}
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) applyButton(ctx context.Context, rep relayed) (string, error) {
	action, reqID, ok := s.signer.CheckButtonPayload(rep.Payload, rep.From)
	if !ok {
		return "", errors.New("this button is not valid for your phone")
	}
	req, err := s.store.Request(ctx, reqID)
	if err != nil {
		return "", errors.New("that request no longer exists")
	}
	if req.Status != StatusOpen {
		return "", errors.New("that request was already " + req.Status)
	}
	users, _ := s.store.Users(ctx)
	var who *User
	for _, u := range users {
		if samePhone(u.Phone, rep.From) && MayDecide(u, req) == nil {
			who = u
			break
		}
	}
	if who == nil {
		return "", errors.New("you are not an approver for that request")
	}
	if answerAction.MatchString(action) { // a1..a9: an option, not "approve"
		return s.applyAnswerButton(ctx, who, req, action)
	}
	if action == "approve" && !buttonTier(req.Tier) {
		return "", errors.New("high-risk requests need your passkey: open " + s.cfg.URL + "/r/" + req.ID)
	}
	d := Decision{RequestID: req.ID, DeviceID: req.DeviceID, Approved: action == "approve", By: who.Name, Via: ViaWhatsApp, At: time.Now().UTC().Truncate(time.Second)}
	s.signer.Sign(&d)
	evidence, _ := json.Marshal(map[string]string{"surface": "whatsapp", "from": rep.From, "message_id": rep.MessageID})
	if err := s.store.Decide(ctx, req.ID, d.Approved, who.Name, ViaWhatsApp, d.At, evidence, d.Signature); err != nil {
		return "", err
	}
	s.log.Info("request decided", "id", req.ID, "approved", d.Approved, "by", who.Name, "via", ViaWhatsApp)
	s.decided(ctx, req)
	verb := map[bool]string{true: "Approved", false: "Denied"}[d.Approved]
	return fmt.Sprintf("Owlid: %s. The agent on %s will be told now.", verb, s.deviceName(ctx, req)), nil
}

const relaySeenSchema = `CREATE TABLE IF NOT EXISTS relay_seen (message_id TEXT PRIMARY KEY, at INTEGER NOT NULL);`

// firstRelay records a relayed WhatsApp message id and reports whether it
// is new: a replayed relay body (a captured, re-sent request) does nothing.
func (s *Store) firstRelay(ctx context.Context, messageID string) bool {
	if messageID == "" {
		return true // nothing to deduplicate on; decisions are idempotent anyway
	}
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO relay_seen (message_id, at) VALUES (?, ?)`, messageID, s.now().Unix())
	if err != nil {
		return true
	}
	n, _ := res.RowsAffected()
	return n == 1
}
