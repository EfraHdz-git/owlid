package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var bundleName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// bundleAgents are the agents a bundle can be limited to.
var bundleAgents = []string{"claude-code", "codex", "cursor", "antigravity", "copilot"}

const maxBundle = 64 << 10

func (s *Server) knowledgeLink(name string) string {
	return s.cfg.URL + "/console/knowledge/" + url.PathEscape(name)
}

func (s *Server) consoleBundles(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	all, err := s.store.Bundles(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	type view struct {
		*Bundle
		Mine bool `json:"mine"` // the caller's agents receive it
	}
	out := []view{}
	for _, b := range all {
		if u.Role != "admin" && b.Status != CatalogActive && b.SubmittedBy != u.Name {
			continue
		}
		mine := b.For(u.Role)
		if u.Role != "admin" && !mine && b.SubmittedBy != u.Name {
			// Listed, but the content is only for its audience.
			t := *b
			t.Content, t.Description, t.Signed, t.Assertion = "", "", nil, nil
			b = &t
		}
		out = append(out, view{b, mine})
	}
	writeJSON(w, map[string]any{"bundles": out, "can_manage": u.Role == "admin", "agents": bundleAgents})
}

// consoleSuggestBundle adds a bundle as pending (anyone).
func (s *Server) consoleSuggestBundle(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var in Bundle
	if decode(r, &in) != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	in.Name = strings.ToLower(strings.TrimSpace(in.Name))
	switch {
	case !bundleName.MatchString(in.Name):
		fail(w, http.StatusBadRequest, "name: lowercase letters, digits and dashes")
		return
	case in.Kind != KindRules && in.Kind != KindSkill:
		fail(w, http.StatusBadRequest, "kind must be rules or skill")
		return
	case strings.TrimSpace(in.Content) == "" || len(in.Content) > maxBundle:
		fail(w, http.StatusBadRequest, "content is required (up to 64 KB of Markdown)")
		return
	}
	if old, err := s.store.BundleByName(r.Context(), in.Name); err == nil && old.Status != CatalogRejected && old.Status != CatalogRemoved {
		fail(w, http.StatusConflict, "a bundle with that name already exists")
		return
	}
	b := &Bundle{Name: in.Name, Title: strings.TrimSpace(in.Title), Description: strings.TrimSpace(in.Description), Kind: in.Kind,
		Content: in.Content, MinRole: "junior", Classification: "internal", Status: CatalogPending, SubmittedBy: u.Name,
		Reason: strings.TrimSpace(in.Reason), Created: time.Now().UTC().Truncate(time.Second)}
	if b.Title == "" {
		b.Title = b.Name
	}
	if err := s.store.SaveBundle(r.Context(), b); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("bundle suggested", "bundle", b.Name, "by", u.Name)
	go s.bundleSuggested(context.WithoutCancel(r.Context()), b)
	writeJSON(w, b)
}

func (s *Server) consoleBundleStatus(status string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := s.requireAdmin(w, r)
		if !ok {
			return
		}
		b, err := s.store.BundleByName(r.Context(), r.PathValue("name"))
		if err != nil {
			fail(w, http.StatusNotFound, "no such bundle")
			return
		}
		var in struct{ Note string }
		_ = decode(r, &in)
		prev := b.Status
		b.Status, b.DecidedBy, b.Note = status, u.Name, strings.TrimSpace(in.Note)
		if err := s.store.SaveBundle(r.Context(), b); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.log.Info("bundle "+status, "bundle", b.Name, "by", u.Name)
		if status == CatalogRejected && prev == CatalogPending && b.SubmittedBy != u.Name {
			go func() {
				ctx := context.WithoutCancel(r.Context())
				if sub, err := s.store.UserByName(ctx, b.SubmittedBy); err == nil {
					s.tellPerson(ctx, s.store.Notifications(ctx), sub, "Owlid: suggestion not approved",
						fmt.Sprintf("Owlid: %s did not approve %q. %s", u.Name, b.Title, b.Note), "bundle rejected")
				}
			}()
		}
		writeJSON(w, b)
	}
}

// DeviceBundle is what a device receives: the admin-signed form (the only
// part it writes), who signed it and the passkey assertion.
type DeviceBundle struct {
	Name      string          `json:"name"`
	Revision  int             `json:"revision"`
	Signed    json.RawMessage `json:"signed"`
	Signer    string          `json:"signer"`
	Assertion *Assertion      `json:"assertion"`
}

// deviceContext returns the bundles the device owner receives;
// ?known=<version> answers 204 when nothing changed.
func (s *Server) deviceContext(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v := s.store.ContextVersion(ctx)
	if k, err := strconv.Atoi(r.URL.Query().Get("known")); err == nil && k == v {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	owner, err := s.store.User(ctx, deviceOf(r).UserID)
	if err != nil {
		fail(w, http.StatusForbidden, "device owner not found")
		return
	}
	all, err := s.store.Bundles(ctx)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []DeviceBundle{}
	for _, b := range all {
		if b.For(owner.Role) && b.Signed != nil {
			out = append(out, DeviceBundle{b.Name, b.Revision, b.Signed, b.Signer, b.Assertion})
		}
	}
	writeJSON(w, map[string]any{"version": v, "bundles": out})
}

func (s *Server) bundleSuggested(ctx context.Context, b *Bundle) {
	ns := s.store.Notifications(ctx)
	users, _ := s.store.Users(ctx)
	for _, u := range users {
		if u.Role == "admin" && u.Name != b.SubmittedBy {
			s.tellPerson(ctx, ns, u, "Owlid: knowledge suggested", fmt.Sprintf("Owlid: %s suggested the %s %q for everyone's agents. Review it: %s",
				b.SubmittedBy, b.Kind, b.Title, s.cfg.URL+"/console/knowledge?bundle="+url.QueryEscape(b.Name)), "bundle suggested")
		}
	}
	s.companyEvent(ctx, ns, "context.suggested", fmt.Sprintf("evt_ctx_%s_%d", b.Name, b.Updated.Unix()), b.Updated,
		map[string]any{"bundle": b.Name, "title": b.Title, "kind": b.Kind, "submitted_by": b.SubmittedBy})
}

func (s *Server) bundlePublished(ctx context.Context, b *Bundle, first bool) {
	ns := s.store.Notifications(ctx)
	users, _ := s.store.Users(ctx)
	verb := map[bool]string{true: "added", false: "updated"}[first]
	what := map[string]string{KindRules: "rules", KindSkill: "skill"}[b.Kind]
	for _, u := range users {
		if !b.For(u.Role) {
			continue
		}
		s.tellPerson(ctx, ns, u, "Owlid: company knowledge", fmt.Sprintf("Owlid: the company %s the %s %q for your agents; they have it from their next session. Read it: %s",
			verb, what, b.Title, s.knowledgeLink(b.Name)), "bundle published")
	}
	s.companyEvent(ctx, ns, "context."+verb, fmt.Sprintf("evt_ctx_%s_%d", b.Name, b.Revision), b.Updated,
		map[string]any{"bundle": b.Name, "title": b.Title, "kind": b.Kind, "revision": b.Revision, "min_role": b.MinRole, "by": b.DecidedBy})
}
