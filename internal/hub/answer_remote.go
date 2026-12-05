package hub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/event"
)

// Answering agents' questions away from the desk: from an AI assistant
// (the answer tool, confirmed with a WhatsApp code bound to the exact
// answers) and from WhatsApp itself (a button per option, MAC-bound to the
// phone like approve and deny). Both are limited to low and medium risk,
// like the hub page; the device accepts only answers among the agent's own
// options, whoever signs them.

type answerIn struct {
	ID      string            `json:"id" jsonschema:"the request id from inbox"`
	Answers map[string]string `json:"answers" jsonschema:"the user's answer to each question: question text to the exact option text"`
	Code    string            `json:"code,omitempty" jsonschema:"the 6-digit code the user received on WhatsApp; omit it to send one"`
}

// answersBinding names exactly these answers, for the code that confirms them.
func answersBinding(answers map[string]string) string {
	keys := make([]string, 0, len(answers))
	for k := range answers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s\x1f%s\x1e", k, answers[k])
	}
	return "answer:" + hex.EncodeToString(h.Sum(nil))
}

func answersText(answers map[string]string) string {
	keys := make([]string, 0, len(answers))
	for k := range answers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%q: %q", k, answers[k]))
	}
	return strings.Join(parts, "; ")
}

// answerable checks that u may answer r remotely.
func answerable(u *User, r *Request) error {
	if err := MayDecide(u, r); err != nil {
		return err
	}
	switch {
	case r.Status != StatusOpen:
		return errors.New("that request was already " + r.Status)
	case len(questionsOf(r)) == 0:
		return errors.New("that request is not a question; use approve or deny")
	case !buttonTier(r.Tier):
		return errors.New("high-risk questions are answered at the agent's own prompt")
	}
	return nil
}

func (s *Server) mcpAnswer(ctx context.Context, u *User, in answerIn) (string, error) {
	r, err := s.store.Request(ctx, in.ID)
	if err != nil {
		return "", errors.New("no such request")
	}
	if err := answerable(u, r); err != nil {
		return "", err
	}
	if err := event.ValidAnswers(questionsOf(r), in.Answers); err != nil {
		return "", err
	}
	binding := answersBinding(in.Answers)
	if in.Code == "" {
		if err := s.sendCode(ctx, u, r, binding, "answers request "+r.ID+" with "+truncate(answersText(in.Answers), 300)); err != nil {
			return "", err
		}
		return "A 6-digit code was sent to the user's WhatsApp naming these answers. Ask the user for it, then call answer again with the same answers and the code.", nil
	}
	if err := s.checkCode(ctx, u, r.ID, in.Code, binding); err != nil {
		return "", err
	}
	ev, _ := json.Marshal(map[string]string{"surface": ViaMCP})
	if err := s.answerRequest(ctx, r, in.Answers, u.Name, ViaMCP, ev); err != nil {
		return "", err
	}
	return fmt.Sprintf("Answered. The agent on %s has been told.", s.deviceName(ctx, r)), nil
}

// --- WhatsApp ---

// numbered lists a request's questions with numbered options.
func numbered(qs []event.Question) string {
	var b strings.Builder
	for i, q := range qs {
		if i > 0 {
			b.WriteString(" ")
		}
		b.WriteString(q.Question)
		for j, o := range q.Options {
			fmt.Fprintf(&b, " %d) %s", j+1, o)
		}
		b.WriteString(".")
	}
	return b.String()
}

// buttonQuestion is the one question a WhatsApp message can answer with
// buttons: a single, single-choice question with at most maxAnswerButtons options.
const maxAnswerButtons = 4

func buttonQuestion(r *Request) (event.Question, bool) {
	qs := questionsOf(r)
	if len(qs) != 1 || qs[0].MultiSelect || len(qs[0].Options) == 0 || len(qs[0].Options) > maxAnswerButtons || !buttonTier(r.Tier) {
		return event.Question{}, false
	}
	return qs[0], true
}

// questionTemplate builds the question template for one person: the body
// names who asks and lists the options; quick replies 1..4 carry signed
// payloads (unused buttons carry a payload that is refused).
func (s *Server) questionTemplate(u *User, req *Request, who string, q event.Question) map[string]any {
	b := s.cfg.Buttons
	lang := b.Language
	if lang == "" {
		lang = "en_US"
	}
	comps := []map[string]any{{"type": "body", "parameters": []map[string]any{
		{"type": "text", "text": who}, {"type": "text", "text": templateParam(reminderNote(req)+numbered([]event.Question{q}), 900)}}}}
	for i := 0; i < maxAnswerButtons; i++ {
		payload := "owlid:none"
		if i < len(q.Options) {
			payload = s.signer.ButtonPayload("a"+strconv.Itoa(i+1), req.ID, u.Phone)
		}
		comps = append(comps, map[string]any{"type": "button", "sub_type": "quick_reply", "index": strconv.Itoa(i),
			"parameters": []map[string]any{{"type": "payload", "payload": payload}}})
	}
	return map[string]any{"messaging_product": "whatsapp", "to": u.Phone, "type": "template",
		"template": map[string]any{"name": b.TemplateQuestion, "language": map[string]string{"code": lang}, "components": comps}}
}

var answerAction = regexp.MustCompile(`^a([1-9])$`)

// applyAnswerButton answers a question from a WhatsApp button tap.
func (s *Server) applyAnswerButton(ctx context.Context, who *User, req *Request, action string) (string, error) {
	m := answerAction.FindStringSubmatch(action)
	q, ok := buttonQuestion(req)
	if m == nil || !ok {
		return "", errors.New("that button does not answer this request; open " + s.cfg.URL + "/r/" + req.ID)
	}
	if err := answerable(who, req); err != nil {
		return "", err
	}
	i, _ := strconv.Atoi(m[1])
	if i > len(q.Options) {
		return "", errors.New("that option does not exist")
	}
	answers := map[string]string{q.Question: q.Options[i-1]}
	ev, _ := json.Marshal(map[string]string{"surface": ViaWhatsApp, "at": time.Now().UTC().Format(time.RFC3339)})
	if err := s.answerRequest(ctx, req, answers, who.Name, ViaWhatsApp, ev); err != nil {
		return "", err
	}
	return fmt.Sprintf("Owlid: answered %q. The agent on %s has been told.", q.Options[i-1], s.deviceName(ctx, req)), nil
}
