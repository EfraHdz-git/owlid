package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/gateway"
	"github.com/EfraHdz-git/owlid/internal/version"
)

// Console API for the catalog. Anyone may submit and see what is active;
// admins discover, approve, reject, remove and set shared secrets. A person
// sets their own token for "personal" servers.

func (s *Server) consoleCatalog(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	all, err := s.store.Catalog(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	type view struct {
		*CatalogServer
		MyTools       []string `json:"my_tools"`
		HasCredential bool     `json:"has_credential"`
	}
	out := []view{}
	for _, c := range all {
		mine := c.SubmittedBy == u.Name
		if u.Role != "admin" && c.Status != CatalogActive && !mine {
			continue
		}
		myTools := c.ToolsFor(u.Role)
		if u.Role != "admin" {
			// Only what the caller gets: their tools, not the access map,
			// other roles' tools or what discovery found.
			t := *c
			t.Access, t.Discovered = nil, nil
			t.Tools = slices.DeleteFunc(slices.Clone(c.Tools), func(x CatalogTool) bool { return !c.Allows(u.Role, x.Name) })
			c = &t
		}
		v := view{CatalogServer: c, MyTools: myTools}
		if v.MyTools == nil {
			v.MyTools = []string{}
		}
		v.HasCredential = c.Auth == AuthPersonal && s.store.Credential(r.Context(), u.ID, c.Name) != ""
		out = append(out, v)
	}
	writeJSON(w, map[string]any{"servers": out, "can_manage": u.Role == "admin", "version": s.store.CatalogVersion(r.Context())})
}

// consoleSubmit adds a server as pending: from anyone, a request; from an
// admin, the first step before discovery and approval.
func (s *Server) consoleSubmit(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var in CatalogServer
	if decode(r, &in) != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	in.Name = strings.ToLower(strings.TrimSpace(in.Name))
	in.URL, in.Command = strings.TrimSpace(in.URL), strings.TrimSpace(in.Command)
	if err := (gateway.Server{URL: in.URL, Command: in.Command}).Validate(in.Name); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Auth == "" {
		in.Auth = AuthNone
	}
	if !slices.Contains([]string{AuthNone, AuthShared, AuthPersonal}, in.Auth) {
		fail(w, http.StatusBadRequest, "auth must be none, shared or personal")
		return
	}
	if old, _, err := s.store.CatalogServerByName(r.Context(), in.Name); err == nil && old.Status != CatalogRejected && old.Status != CatalogRemoved {
		fail(w, http.StatusConflict, "a server with that name is already in the catalog")
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	c := &CatalogServer{Name: in.Name, Title: strings.TrimSpace(in.Title), Description: strings.TrimSpace(in.Description),
		URL: in.URL, Command: in.Command, Args: in.Args, Auth: in.Auth, AuthHeader: strings.TrimSpace(in.AuthHeader), AuthPrefix: in.AuthPrefix,
		Access: map[string][]string{}, Tools: []CatalogTool{}, Status: CatalogPending, SubmittedBy: u.Name,
		Reason: strings.TrimSpace(in.Reason), Created: now}
	if c.Title == "" {
		c.Title = c.Name
	}
	empty := ""
	if err := s.store.SaveCatalog(r.Context(), c, &empty); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("catalog submission", "server", c.Name, "by", u.Name)
	go s.catalogSubmitted(context.WithoutCancel(r.Context()), c)
	writeJSON(w, c)
}

// adminServer loads the named server for an admin action.
func (s *Server) adminServer(w http.ResponseWriter, r *http.Request) (*User, *CatalogServer, string, bool) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return nil, nil, "", false
	}
	c, sealed, err := s.store.CatalogServerByName(r.Context(), r.PathValue("name"))
	if err != nil {
		fail(w, http.StatusNotFound, "no such server in the catalog")
		return nil, nil, "", false
	}
	return u, c, sealed, true
}

// consoleDiscover connects to a URL server from the hub and records the
// tools it offers, with their hashes and any sign of tool poisoning.
func (s *Server) consoleDiscover(w http.ResponseWriter, r *http.Request) {
	u, c, sealed, ok := s.adminServer(w, r)
	if !ok {
		return
	}
	if c.URL == "" {
		fail(w, http.StatusBadRequest, "the hub cannot start command servers: approve without a tool list and devices pin the tools on first use")
		return
	}
	headers, err := s.authHeaders(r.Context(), c, sealed, u)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	tools, err := s.discoverTools(r.Context(), c.URL, headers)
	if err != nil {
		fail(w, http.StatusBadGateway, "could not list the server's tools: "+err.Error())
		return
	}
	c.Discovered = tools
	if err := s.store.SaveCatalog(r.Context(), c, nil); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, c)
}

// discoverTools lists a submitted server's tools. Anyone may submit a URL,
// so the hub connects only to public addresses, follows no redirects and
// never expands ${VAR} from its own environment.
func (s *Server) discoverTools(ctx context.Context, endpoint string, headers map[string]string) ([]CatalogTool, error) {
	if err := validCallback(endpoint, s.cfg.AllowPrivateWebhooks); err != nil {
		return nil, errors.New("the server URL must be https")
	}
	client := &http.Client{Transport: withHeaders{headers, s.hooks.Transport}, CheckRedirect: s.hooks.CheckRedirect}
	t := &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: client}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "owlid-hub", Version: version.Version}, nil).Connect(ctx, t, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cs.Close() }()
	out := []CatalogTool{}
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		out = append(out, CatalogTool{Name: tool.Name, Description: truncate(tool.Description, 600),
			Hash: gateway.ToolHash(tool), Suspicious: gateway.Suspicious(tool), Input: tool.InputSchema})
	}
	return out, nil
}

// authHeaders builds the auth header for a server: the shared secret, or
// the given person's own token.
func (s *Server) authHeaders(ctx context.Context, c *CatalogServer, sealed string, u *User) (map[string]string, error) {
	header, prefix := c.AuthHeader, c.AuthPrefix
	if header == "" {
		header = "Authorization"
	}
	if prefix == "" && header == "Authorization" {
		prefix = "Bearer "
	}
	var secret string
	var err error
	switch c.Auth {
	case AuthShared:
		if sealed == "" {
			return nil, errors.New("set the shared secret first")
		}
		secret, err = s.signer.Open(sealed, "catalog:"+c.Name)
	case AuthPersonal:
		cred := s.store.Credential(ctx, u.ID, c.Name)
		if cred == "" {
			return nil, errNeedsCredential
		}
		secret, err = s.signer.Open(cred, "cred:"+u.ID+":"+c.Name)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return map[string]string{header: prefix + secret}, nil
}

var errNeedsCredential = errors.New("add your own token for this server first")

// consoleApprove publishes a server: the chosen discovered tools become the
// approved definitions, and the access map decides who gets which tools.
func (s *Server) consoleApprove(w http.ResponseWriter, r *http.Request) {
	u, c, _, ok := s.adminServer(w, r)
	if !ok {
		return
	}
	var in struct {
		Access   map[string][]string `json:"access"`
		Tools    []string            `json:"tools"`
		Note     string              `json:"note"`
		Examples []CatalogExample    `json:"examples"`
	}
	if decode(r, &in) != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	for role, globs := range in.Access {
		if !slices.Contains(Roles, role) {
			fail(w, http.StatusBadRequest, "unknown role "+role)
			return
		}
		for _, g := range globs {
			if _, err := path.Match(g, "x"); err != nil || strings.TrimSpace(g) == "" {
				fail(w, http.StatusBadRequest, "bad tool pattern "+g)
				return
			}
		}
	}
	if len(in.Access) == 0 {
		fail(w, http.StatusBadRequest, "choose which roles get which tools")
		return
	}
	approved := []CatalogTool{}
	for _, t := range c.Discovered {
		if slices.Contains(in.Tools, t.Name) {
			approved = append(approved, t)
		}
	}
	if c.URL != "" && len(approved) == 0 {
		fail(w, http.StatusBadRequest, "discover the server's tools and choose the ones to approve")
		return
	}
	first := c.Status != CatalogActive
	examples := []CatalogExample{}
	for _, ex := range in.Examples {
		ex.Prompt, ex.Result = truncate(strings.TrimSpace(ex.Prompt), 500), truncate(strings.TrimSpace(ex.Result), 4000)
		if ex.Prompt != "" && len(examples) < 5 {
			examples = append(examples, ex)
		}
	}
	if !first && sameJSON(c.Access, in.Access) && sameJSON(c.Tools, approved) && sameJSON(c.Examples, examples) {
		writeJSON(w, c) // nothing changed (a double click): no new version, nobody told again
		return
	}
	c.Access, c.Tools, c.Status, c.DecidedBy, c.Note, c.Examples = in.Access, approved, CatalogActive, u.Name, strings.TrimSpace(in.Note), examples
	if err := s.store.SaveCatalog(r.Context(), c, nil); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("catalog approved", "server", c.Name, "tools", len(approved), "by", u.Name)
	go s.catalogPublished(context.WithoutCancel(r.Context()), c, first)
	writeJSON(w, c)
}

func (s *Server) consoleCatalogStatus(status string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, c, _, ok := s.adminServer(w, r)
		if !ok {
			return
		}
		var in struct{ Note string }
		_ = decode(r, &in)
		prev := c.Status
		c.Status, c.DecidedBy, c.Note = status, u.Name, strings.TrimSpace(in.Note)
		if err := s.store.SaveCatalog(r.Context(), c, nil); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.log.Info("catalog "+status, "server", c.Name, "by", u.Name)
		if status == CatalogRejected && prev == CatalogPending {
			go s.catalogRejected(context.WithoutCancel(r.Context()), c)
		}
		writeJSON(w, c)
	}
}

// consoleSharedSecret sets a server's company secret (admins).
func (s *Server) consoleSharedSecret(w http.ResponseWriter, r *http.Request) {
	u, c, _, ok := s.adminServer(w, r)
	if !ok {
		return
	}
	var in struct{ Secret string }
	if decode(r, &in) != nil || strings.TrimSpace(in.Secret) == "" {
		fail(w, http.StatusBadRequest, "secret required")
		return
	}
	sealed := s.signer.Seal(strings.TrimSpace(in.Secret), "catalog:"+c.Name)
	if err := s.store.SaveCatalog(r.Context(), c, &sealed); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("catalog shared secret set", "server", c.Name, "by", u.Name)
	writeJSON(w, map[string]bool{"ok": true})
}

// consoleMyCredential sets or clears the caller's own token for a server.
func (s *Server) consoleMyCredential(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	c, _, err := s.store.CatalogServerByName(r.Context(), r.PathValue("name"))
	if err != nil || c.Auth != AuthPersonal {
		fail(w, http.StatusNotFound, "that server does not take personal tokens")
		return
	}
	var in struct {
		Secret string
		Clear  bool
	}
	if decode(r, &in) != nil || (!in.Clear && strings.TrimSpace(in.Secret) == "") {
		fail(w, http.StatusBadRequest, "token required")
		return
	}
	sealed := ""
	if !in.Clear {
		sealed = s.signer.Seal(strings.TrimSpace(in.Secret), "cred:"+u.ID+":"+c.Name)
	}
	if err := s.store.SetCredential(r.Context(), u.ID, c.Name, sealed); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("catalog credential changed", "server", c.Name, "user", u.Name, "clear", in.Clear)
	writeJSON(w, map[string]bool{"ok": true})
}

// sameJSON compares values as stored (nil and empty lists are the same).
func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	norm := func(d []byte) string {
		if string(d) == "null" {
			return "[]"
		}
		return string(d)
	}
	return norm(x) == norm(y)
}

// withHeaders adds fixed headers to every request (a server's credential).
type withHeaders struct {
	headers map[string]string
	next    http.RoundTripper
}

func (h withHeaders) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range h.headers {
		r.Header.Set(k, v)
	}
	return h.next.RoundTrip(r)
}
