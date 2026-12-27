package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/notify"
)

// requestView is a request as the browser sees it.
type requestView struct {
	*Request
	Quorum    int      `json:"quorum,omitempty"`    // approvers needed (two-person rule)
	Approvals []string `json:"approvals,omitempty"` // who approved so far
	Owner     string   `json:"owner"`
	Device    string   `json:"device"`
	CanDecide bool     `json:"can_decide"`
	Why       string   `json:"why,omitempty"` // why the viewer cannot decide
	// Intent is what the agent says it is doing (its claim); Sees is what
	// Owlid sees the action do. Both in plain words, above the exact action.
	Intent string `json:"intent,omitempty"`
	Sees   string `json:"sees,omitempty"`
	// Explain is Owlid's assistant (the lead agent) on the request, in plain
	// words, when it explained it.
	Explain string `json:"explain,omitempty"`
}

// plainWords returns the agent's stated intent and Owlid's own summary of
// a stored request.
func plainWords(data []byte) (intent, sees string) {
	var ar approval.Request
	if json.Unmarshal(data, &ar) != nil {
		return "", ""
	}
	return ar.ToolCall.Intent, notify.Action(ar.ToolCall)
}

func (s *Server) view(r *http.Request, u *User, req *Request) requestView {
	v := requestView{Request: req}
	v.Intent, v.Sees = plainWords(req.Data)
	v.Explain = leadExplain(req)
	if need, by := s.quorumStatus(r.Context(), req); need > 1 {
		v.Quorum, v.Approvals = need, by
	}
	if o, err := s.store.User(r.Context(), req.OwnerID); err == nil {
		v.Owner = o.Display
	}
	if ds, err := s.store.Devices(r.Context(), req.OwnerID); err == nil {
		for _, d := range ds {
			if d.ID == req.DeviceID {
				v.Device = d.Name
			}
		}
	}
	if err := MayDecide(u, req); err != nil {
		v.Why = err.Error()
	} else {
		v.CanDecide = req.Status == StatusOpen
	}
	return v
}

func (s *Server) inbox(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	open, err := s.store.Inbox(r.Context(), u)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	recent, err := s.store.Recent(r.Context(), u, 20)
	if err != nil {
		s.log.Error("inbox recent", "err", err)
	}
	out := map[string][]requestView{"open": {}, "recent": {}}
	for _, q := range open {
		out["open"] = append(out["open"], s.view(r, u, q))
	}
	for _, q := range recent {
		out["recent"] = append(out["recent"], s.view(r, u, q))
	}
	writeJSON(w, out)
}

// request shows one request to its owner or to someone who may decide it.
func (s *Server) request(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	req, err := s.store.Request(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusNotFound, "no such request")
		return
	}
	if req.OwnerID != u.ID && MayDecide(u, req) != nil {
		fail(w, http.StatusNotFound, "no such request") // do not reveal others' requests
		return
	}
	writeJSON(w, s.view(r, u, req))
}

// decideBegin starts the passkey confirmation of one decision. The
// challenge commits to the request, the action and the data shown.
func (s *Server) decideBegin(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	if decode(r, &body) != nil || (body.Action != "approve" && body.Action != "deny") {
		fail(w, http.StatusBadRequest, "action must be approve or deny")
		return
	}
	req, err := s.store.Request(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusNotFound, "no such request")
		return
	}
	if err := MayDecide(u, req); err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	if body.Action == "approve" && len(questionsOf(req)) > 0 {
		fail(w, http.StatusConflict, ErrNeedsAnswers.Error()) // before the passkey prompt
		return
	}
	if body.Action == "approve" && approvedBy(s.store.approvalsOf(r.Context(), req.ID), u.Name) {
		fail(w, http.StatusConflict, "you already approved this request; it needs another person")
		return
	}
	if req.Status != StatusOpen {
		fail(w, http.StatusConflict, "this request was already "+req.Status)
		return
	}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	var shown approval.Request
	if err := json.Unmarshal(req.Data, &shown); err != nil {
		fail(w, http.StatusInternalServerError, "unreadable request")
		return
	}
	challenge := ApprovalChallenge(req.ID, body.Action, ActionDigest(shown), nonce)
	assertion, session, err := s.wa.BeginLogin(u, webauthn.WithChallenge(challenge),
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		fail(w, http.StatusBadRequest, "you have no passkey registered: "+err.Error())
		return
	}
	id := s.cer.put(&ceremony{session: *session, purpose: "decide:" + req.ID + ":" + body.Action, userID: u.ID, nonce: nonce})
	writeJSON(w, map[string]any{"ceremony": id, "options": assertion})
}

// decideFinish verifies the passkey assertion, records the decision with
// the assertion as evidence, signs it for the device and wakes its poll.
func (s *Server) decideFinish(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	id, action := r.PathValue("id"), r.URL.Query().Get("action")
	cer, ok := s.cer.take(r.URL.Query().Get("ceremony"), "decide:"+id+":"+action)
	if !ok || cer.userID != u.ID {
		fail(w, http.StatusBadRequest, "this confirmation expired; try again")
		return
	}
	req, err := s.store.Request(r.Context(), id)
	if err != nil {
		fail(w, http.StatusNotFound, "no such request")
		return
	}
	if err := MayDecide(u, req); err != nil { // re-checked: roles may have changed
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	evidence, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		fail(w, http.StatusBadRequest, "bad assertion")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(evidence))
	if err := s.verifyDecision(r, u, cer); err != nil {
		fail(w, http.StatusUnauthorized, err.Error())
		return
	}
	a, err := AssertionFromBrowser(evidence)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	evidence, _ = json.Marshal(Evidence{Assertion: a, Nonce: base64.RawURLEncoding.EncodeToString(cer.nonce)})
	d := Decision{RequestID: req.ID, DeviceID: req.DeviceID, Approved: action == "approve", By: u.Name, Via: ViaPasskey, At: time.Now().UTC().Truncate(time.Second)}
	if d.Approved && quorumOf(req) > 1 {
		cosigners, done, err := s.approvePart(r.Context(), req, u, evidence)
		if err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		if !done {
			writeJSON(w, map[string]any{"status": StatusOpen, "approvals": len(s.store.approvalsOf(r.Context(), req.ID)), "needed": quorumOf(req)})
			return
		}
		d.Cosigners = cosigners
	}
	s.signer.Sign(&d)
	if err := s.store.Decide(r.Context(), req.ID, d.Approved, u.Name, ViaPasskey, d.At, evidence, d.Signature); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	s.log.Info("request decided", "id", req.ID, "approved", d.Approved, "by", u.Name, "device", req.DeviceID)
	s.decided(r.Context(), req)
	writeJSON(w, map[string]any{"status": map[bool]string{true: StatusApproved, false: StatusDenied}[d.Approved]})
}

func (s *Server) deviceCodeInfo(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	name, err := s.store.DeviceCodeName(r.Context(), r.PathValue("code"))
	if err != nil {
		fail(w, http.StatusNotFound, "that code is unknown or expired; run `owlid login` again")
		return
	}
	// Where the login started, and where the person approving it is: a
	// link sent by someone else (phishing) shows a different address.
	from, at := s.loginOrigin(NormalizeUserCode(r.PathValue("code")))
	writeJSON(w, map[string]string{"device": name, "code": NormalizeUserCode(r.PathValue("code")), "from": from, "at": at, "you": clientIP(r)})
}

func (s *Server) deviceCodeAnswer(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if !s.limit.allow("code:"+u.ID, 20) {
		fail(w, http.StatusTooManyRequests, "too many attempts; wait a minute")
		return
	}
	var body struct {
		Approve bool `json:"approve"`
	}
	if decode(r, &body) != nil {
		fail(w, http.StatusBadRequest, "approve is required")
		return
	}
	if err := s.store.AnswerDeviceCode(r.Context(), r.PathValue("code"), u.ID, body.Approve); err != nil {
		fail(w, http.StatusNotFound, "that code is unknown or expired; run `owlid login` again")
		return
	}
	s.log.Info("device code answered", "user", u.Name, "approved", body.Approve)
	if body.Approve {
		from, _ := s.loginOrigin(NormalizeUserCode(r.PathValue("code")))
		go s.tellPerson(context.WithoutCancel(r.Context()), s.store.Notifications(r.Context()), u, "Owlid: a machine was linked to your account",
			"A machine was linked to your Owlid account just now (login started from "+from+"). If this was not you, revoke it under Devices: "+s.cfg.URL+"/devices", "device")
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) devices(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	ds, err := s.store.Devices(r.Context(), u.ID)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	type deviceView struct {
		Device
		Audit AuditState `json:"audit"`
	}
	out := []deviceView{}
	for _, d := range ds {
		st, _ := s.store.AuditHead(r.Context(), d.ID)
		out = append(out, deviceView{Device: d, Audit: st})
	}
	writeJSON(w, out)
}

func (s *Server) revokeDevice(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	ds, _ := s.store.Devices(r.Context(), u.ID)
	for _, d := range ds {
		if d.ID == r.PathValue("id") {
			if err := s.store.RevokeDevice(r.Context(), d.ID); err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, map[string]bool{"ok": true})
			return
		}
	}
	fail(w, http.StatusNotFound, "no such device")
}

// Login origins: the address each device-code login started from, kept in
// memory for the life of the code (minutes) to show to the approver.
type loginOrigin struct {
	ip string
	at time.Time
}

var (
	loginOriginsMu sync.Mutex
	loginOrigins   = map[string]loginOrigin{}
)

func (s *Server) rememberLoginOrigin(userCode, ip string) {
	loginOriginsMu.Lock()
	defer loginOriginsMu.Unlock()
	now := time.Now()
	for k, v := range loginOrigins {
		if now.Sub(v.at) > DeviceCodeTTL {
			delete(loginOrigins, k)
		}
	}
	loginOrigins[NormalizeUserCode(userCode)] = loginOrigin{ip: ip, at: now}
}

func (s *Server) loginOrigin(userCode string) (ip, at string) {
	loginOriginsMu.Lock()
	defer loginOriginsMu.Unlock()
	o, ok := loginOrigins[userCode]
	if !ok {
		return "an unknown address", ""
	}
	return o.ip, o.at.UTC().Format(time.RFC3339)
}
