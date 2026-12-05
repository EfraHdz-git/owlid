package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/task"
)

type deviceKey struct{}

// deviceAuth authenticates a daemon by its bearer token.
func (s *Server) deviceAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			fail(w, http.StatusUnauthorized, "device token required")
			return
		}
		d, err := s.store.DeviceByToken(r.Context(), tok)
		if err != nil {
			fail(w, http.StatusUnauthorized, "this device is not enrolled (or was revoked): run `owlid login` again")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), deviceKey{}, d)))
	})
}

func deviceOf(r *http.Request) *Device { return r.Context().Value(deviceKey{}).(*Device) }

// deviceCode starts `owlid login`.
func (s *Server) deviceCode(w http.ResponseWriter, r *http.Request) {
	if !s.limit.allow("dc:"+clientIP(r), 10) {
		fail(w, http.StatusTooManyRequests, "too many attempts; wait a minute")
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if decode(r, &body) != nil || strings.TrimSpace(body.Name) == "" || len(body.Name) > 100 {
		fail(w, http.StatusBadRequest, "name (the machine name) is required")
		return
	}
	code, user, err := s.store.NewDeviceCode(r.Context(), strings.TrimSpace(body.Name))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.rememberLoginOrigin(user, clientIP(r))
	writeJSON(w, map[string]any{
		"device_code": code, "user_code": user, "interval": 3, "expires_in": int(DeviceCodeTTL.Seconds()),
		"verification_uri": s.cfg.URL + "/device", "verification_uri_complete": s.cfg.URL + "/device?code=" + user,
	})
}

// deviceToken is polled by `owlid login` until the person confirms.
func (s *Server) deviceToken(w http.ResponseWriter, r *http.Request) {
	if !s.limit.allow("dt:"+clientIP(r), 60) {
		fail(w, http.StatusTooManyRequests, "slow down")
		return
	}
	var body struct {
		DeviceCode string `json:"device_code"`
	}
	if decode(r, &body) != nil {
		fail(w, http.StatusBadRequest, "device_code is required")
		return
	}
	d, tok, err := s.store.ClaimDeviceCode(r.Context(), body.DeviceCode)
	switch {
	case errors.Is(err, ErrPending):
		fail(w, http.StatusPreconditionRequired, "authorization_pending")
		return
	case err != nil:
		fail(w, http.StatusBadRequest, "expired_or_denied")
		return
	}
	u, _ := s.store.User(r.Context(), d.UserID)
	s.log.Info("device enrolled", "device", d.ID, "name", d.Name, "user", u.Name)
	writeJSON(w, map[string]string{"device_id": d.ID, "token": tok, "user": u.Name, "hub_key": s.signer.Public()})
}

// deviceSettings tells a device the company settings it acts on.
func (s *Server) deviceSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]bool{"task_context": s.store.LeadSettings(r.Context()).sharesTask(), "reports": s.store.ReportSettings(r.Context()).Enabled})
}

// deviceRequest receives an escalation (class B data, redacted by the daemon).
func (s *Server) deviceRequest(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	if !s.limit.allow("req:"+d.ID, 120) {
		fail(w, http.StatusTooManyRequests, "too many requests from this device")
		return
	}
	var body approval.Request
	if decode(r, &body) != nil || body.ID == "" || len(body.ID) > 64 {
		fail(w, http.StatusBadRequest, "a request with an id is required")
		return
	}
	if !s.store.LeadSettings(r.Context()).sharesTask() {
		body.Task = "" // the company did not ask for it: never stored
	}
	body.Task = task.Clean(body.Task)
	data, _ := json.Marshal(body)
	req := &Request{ID: body.ID, DeviceID: d.ID, OwnerID: d.UserID, Data: data, Approvers: body.Hit.Approvers, Tier: string(body.Hit.Tier)}
	if err := s.store.CreateRequest(r.Context(), req); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	s.log.Info("request received", "id", req.ID, "device", d.Name, "tier", req.Tier, "approvers", strings.Join(req.Approvers, ","))
	req.Status = StatusOpen
	s.otelRequest(r.Context(), req, "owlid.request.raised")
	go func(ctx context.Context, req *Request) { // its own copy: the handler goes on reading the original
		if s.triage(ctx, req) {
			return // the lead agent settled it: nobody is interrupted
		}
		if fresh, err := s.store.Request(ctx, req.ID); err == nil {
			req = fresh // carries the lead agent's recommendation
		}
		s.notify(ctx, req)
	}(context.WithoutCancel(r.Context()), req)
	writeJSON(w, map[string]string{"url": s.cfg.URL + "/r/" + body.ID})
}

// deviceClose withdraws a request answered on the device itself.
func (s *Server) deviceClose(w http.ResponseWriter, r *http.Request) {
	if err := s.store.CloseRequest(r.Context(), r.PathValue("id"), deviceOf(r).ID); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// deviceEvents long-polls for decisions on this device's requests.
func (s *Server) deviceEvents(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	wait = min(max(wait, 0), 50)
	deadline := time.After(time.Duration(wait) * time.Second)
	woken := false
	// The device says which controls it last saw: if they changed (a stop
	// or a resume between two polls, when no wake could reach it), answer
	// at once instead of waiting out the poll.
	// Older devices do not send it: they keep the wake-only behavior.
	seen, sent := r.URL.Query().Get("controls"), r.URL.Query().Has("controls")
	for {
		woke := s.waitFor(d.ID) // registered before reading, so no decision is missed
		pending, err := s.store.Undelivered(r.Context(), d.ID)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		ctl := s.store.controls(r.Context(), d.ID)
		if len(pending) > 0 || wait == 0 || woken || (sent && ctl.Tag() != seen) { // a wake with no decision is a control change (a stop)
			out := make([]Decision, 0, len(pending))
			for _, q := range pending {
				d := Decision{RequestID: q.ID, DeviceID: q.DeviceID, Approved: q.Status == StatusApproved,
					By: q.DecidedBy, Via: q.Via, At: q.DecidedAt.UTC(), Signature: q.Signature}
				if q.Via == ViaPasskey {
					d.Evidence = q.Evidence
				}
				if d.Approved {
					d.Answers, d.Cosigners = q.Answers, q.Cosigners
				}
				out = append(out, d)
			}
			writeJSON(w, map[string]any{"decisions": out, "controls": ctl, "controls_tag": ctl.Tag()})
			return
		}
		select {
		case <-woke:
			woken = true
		case <-deadline:
			ctl := s.store.controls(r.Context(), d.ID)
			writeJSON(w, map[string]any{"decisions": []Decision{}, "controls": ctl, "controls_tag": ctl.Tag()})
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) deviceAck(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if decode(r, &body) != nil || len(body.IDs) > 500 {
		fail(w, http.StatusBadRequest, "ids is required")
		return
	}
	if err := s.store.Ack(r.Context(), deviceOf(r).ID, body.IDs); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
