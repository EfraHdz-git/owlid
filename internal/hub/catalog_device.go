package hub

import (
	"errors"
	"net/http"
	"strconv"
)

// DeviceCatalogServer is what a device's gateway needs for one server: how
// to reach it, which tools its owner may use, and the approved definitions.
// It carries no credential: Leased says the daemon must borrow one for
// each use (leases.go).
type DeviceCatalogServer struct {
	Name    string   `json:"name"`
	Title   string   `json:"title"`
	URL     string   `json:"url,omitempty"`
	Command string   `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
	Leased  bool     `json:"leased,omitempty"`
	Allow   []string `json:"allow"`
	// Tools are the approved definitions; empty means the device pins the
	// tools on first use (command servers the hub cannot start).
	Tools []CatalogTool `json:"tools"`
	// NeedsCredential: the owner has not added their own token yet.
	NeedsCredential bool `json:"needs_credential,omitempty"`
}

// DeviceCatalog is the device's view of the company catalog.
type DeviceCatalog struct {
	Version int                   `json:"version"`
	Servers []DeviceCatalogServer `json:"servers"`
}

// deviceCatalog returns the active servers the device owner may use.
// ?known=<version> returns 204 when nothing changed (cheap polling).
func (s *Server) deviceCatalog(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	ctx := r.Context()
	v := s.store.CatalogVersion(ctx)
	if k, err := strconv.Atoi(r.URL.Query().Get("known")); err == nil && k == v {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	owner, err := s.store.User(ctx, d.UserID)
	if err != nil {
		fail(w, http.StatusForbidden, "device owner not found")
		return
	}
	all, err := s.store.Catalog(ctx)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := DeviceCatalog{Version: v, Servers: []DeviceCatalogServer{}}
	for _, c := range all {
		allow := c.ToolsFor(owner.Role)
		if c.Status != CatalogActive || len(allow) == 0 {
			continue
		}
		ds := DeviceCatalogServer{Name: c.Name, Title: c.Title, URL: c.URL, Command: c.Command, Args: c.Args, Allow: allow, Tools: []CatalogTool{}}
		for _, t := range c.Tools {
			if c.Allows(owner.Role, t.Name) {
				ds.Tools = append(ds.Tools, CatalogTool{Name: t.Name, Hash: t.Hash})
			}
		}
		_, sealed, _ := s.store.CatalogServerByName(ctx, c.Name)
		headers, err := s.authHeaders(ctx, c, sealed, owner) // only to learn whether one is needed and available
		switch {
		case errors.Is(err, errNeedsCredential):
			ds.NeedsCredential = true
		case err != nil:
			s.log.Warn("catalog credential unavailable", "server", c.Name, "user", owner.Name, "err", err)
			continue
		}
		ds.Leased = len(headers) > 0
		out.Servers = append(out.Servers, ds)
	}
	writeJSON(w, out)
}
