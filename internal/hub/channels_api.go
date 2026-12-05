package hub

import (
	"net/http"
	"net/url"
	"strings"
)

// Console API for chat channels (admins only). The webhook URL is write
// only: once saved it is sealed and only its host is ever shown again.

func (s *Server) consoleChannels(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	out := []ChatChannel{}
	for _, c := range s.store.chatChannels(r.Context()) {
		out = append(out, c.ChatChannel)
	}
	writeJSON(w, out)
}

// consoleSaveChannel adds a channel (no id) or changes one (id; url optional).
func (s *Server) consoleSaveChannel(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var in struct {
		ChatChannel
		URL string `json:"url"`
	}
	if decode(r, &in) != nil {
		fail(w, http.StatusBadRequest, "a channel is required")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	_, kindOK := chatHosts[in.Kind]
	_, reqOK := tierRank[in.Requests]
	_, findOK := tierRank[in.Findings]
	switch {
	case !kindOK:
		fail(w, http.StatusBadRequest, "kind must be teams or slack")
		return
	case in.Name == "" || len(in.Name) > 80:
		fail(w, http.StatusBadRequest, "a name of at most 80 characters is required")
		return
	case (in.Requests != "" && !reqOK) || (in.Findings != "" && !findOK):
		fail(w, http.StatusBadRequest, "requests and findings take low, medium, high, critical or nothing")
		return
	}
	ctx := r.Context()
	chatMu.Lock()
	defer chatMu.Unlock()
	cs := s.store.chatChannels(ctx)
	i := -1
	for j := range cs {
		if in.ID != "" && cs[j].ID == in.ID {
			i = j
		}
	}
	if in.ID != "" && i < 0 {
		fail(w, http.StatusNotFound, "no such channel")
		return
	}
	if i < 0 {
		if in.URL == "" {
			fail(w, http.StatusBadRequest, "the webhook URL is required")
			return
		}
		cs = append(cs, storedChannel{ChatChannel: ChatChannel{ID: newID()}})
		i = len(cs) - 1
	} else if cs[i].Kind != in.Kind && in.URL == "" {
		fail(w, http.StatusBadRequest, "changing the kind needs that product's webhook URL")
		return
	}
	c := &cs[i]
	if in.URL != "" {
		target, err := s.validChatURL(in.Kind, in.URL)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		u, _ := url.Parse(target)
		c.Sealed, c.Host, c.LastAt, c.LastError = s.signer.Seal(target, "channel:"+c.ID), u.Hostname(), 0, ""
	}
	c.Kind, c.Name, c.Requests, c.Findings, c.Containment, c.Weekly = in.Kind, in.Name, in.Requests, in.Findings, in.Containment, in.Weekly
	if err := s.store.setChatChannels(ctx, cs); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("chat channel saved", "channel", c.Name, "kind", c.Kind, "by", admin.Name)
	writeJSON(w, c.ChatChannel)
}

func (s *Server) consoleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	chatMu.Lock()
	defer chatMu.Unlock()
	cs := s.store.chatChannels(ctx)
	out := cs[:0]
	for _, c := range cs {
		if c.ID != r.PathValue("id") {
			out = append(out, c)
		}
	}
	if len(out) == len(cs) {
		fail(w, http.StatusNotFound, "no such channel")
		return
	}
	if err := s.store.setChatChannels(ctx, out); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("chat channel removed", "channel", r.PathValue("id"), "by", admin.Name)
	writeJSON(w, map[string]bool{"removed": true})
}

// consoleTestChannel posts a test card now and reports the outcome.
func (s *Server) consoleTestChannel(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	for _, c := range s.store.chatChannels(r.Context()) {
		if c.ID != r.PathValue("id") {
			continue
		}
		err := s.postChannel(r.Context(), c, chatMsg{Title: "Owlid is connected", Tone: "good",
			Text:  "This channel will receive what you chose in the Owlid console. Sent as a test by " + admin.Display + ".",
			Facts: [][2]string{{"Channel", c.Name}}, Link: s.cfg.URL + "/console/notifications", LinkLabel: "Open the console"})
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"delivered": true})
		return
	}
	fail(w, http.StatusNotFound, "no such channel")
}
