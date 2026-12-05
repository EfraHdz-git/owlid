package hub

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// Catalog news: admins hear about submissions, submitters about decisions,
// and everyone who gets a new or changed server about it. Agents learn
// through their gateway (the device catalog version changes).

// serverLink opens one server's docs page: what it does and how to use it.
func (s *Server) serverLink(name string) string {
	return s.cfg.URL + "/console/docs/" + url.PathEscape(name)
}

// reviewLink opens a server in the admins' Tools page.
func (s *Server) reviewLink(name string) string {
	return s.cfg.URL + "/console/tools?server=" + url.QueryEscape(name)
}

func (s *Server) catalogSubmitted(ctx context.Context, c *CatalogServer) {
	ns := s.store.Notifications(ctx)
	users, _ := s.store.Users(ctx)
	why := ""
	if c.Reason != "" {
		why = " Why: " + truncate(c.Reason, 200)
	}
	text := fmt.Sprintf("Owlid: %s asked to add the MCP server %q to the company catalog.%s Review it: %s", c.SubmittedBy, c.Title, why, s.reviewLink(c.Name))
	for _, u := range users {
		if u.Role == "admin" && u.Name != c.SubmittedBy {
			s.tellPerson(ctx, ns, u, "Owlid: tool submitted", text, "catalog submitted")
		}
	}
	s.companyEvent(ctx, ns, "catalog.submitted", fmt.Sprintf("evt_cat_%s_%d", c.Name, c.Updated.Unix()), c.Updated,
		map[string]any{"server": c.Name, "title": c.Title, "submitted_by": c.SubmittedBy, "reason": c.Reason})
}

func (s *Server) catalogPublished(ctx context.Context, c *CatalogServer, first bool) {
	ns := s.store.Notifications(ctx)
	users, _ := s.store.Users(ctx)
	verb := "updated"
	if first {
		verb = "added"
	}
	for _, u := range users {
		globs := c.ToolsFor(u.Role)
		if len(globs) == 0 {
			continue
		}
		n := 0
		for _, t := range c.Tools {
			if c.Allows(u.Role, t.Name) {
				n++
			}
		}
		what := fmt.Sprintf("%d tools", n)
		if len(c.Tools) == 0 {
			what = "its tools (" + strings.Join(globs, ", ") + ")"
		}
		text := fmt.Sprintf("Owlid: the company %s the MCP server %q for your agents: %s. Open sessions pick it up automatically. What it does and how to use it: %s",
			verb, c.Title, what, s.serverLink(c.Name))
		if c.Auth == AuthPersonal && s.store.Credential(ctx, u.ID, c.Name) == "" {
			text += " It needs your own token: add it on that page."
		}
		s.tellPerson(ctx, ns, u, "Owlid: new tools", text, "catalog published")
	}
	if first && c.SubmittedBy != c.DecidedBy {
		if sub, err := s.store.UserByName(ctx, c.SubmittedBy); err == nil && len(c.ToolsFor(sub.Role)) == 0 {
			s.tellPerson(ctx, ns, sub, "Owlid: tool approved", fmt.Sprintf("Owlid: %s approved your request to add %q (not for your role yet).", c.DecidedBy, c.Title), "catalog approved")
		}
	}
	s.companyEvent(ctx, ns, "catalog."+verb, fmt.Sprintf("evt_cat_%s_%d", c.Name, c.Updated.Unix()), c.Updated,
		map[string]any{"server": c.Name, "title": c.Title, "tools": len(c.Tools), "access": c.Access, "by": c.DecidedBy})
}

func (s *Server) catalogRejected(ctx context.Context, c *CatalogServer) {
	ns := s.store.Notifications(ctx)
	sub, err := s.store.UserByName(ctx, c.SubmittedBy)
	if err != nil || c.SubmittedBy == c.DecidedBy {
		return
	}
	note := ""
	if c.Note != "" {
		note = " Note: " + truncate(c.Note, 300)
	}
	s.tellPerson(ctx, ns, sub, "Owlid: tool not approved", fmt.Sprintf("Owlid: %s did not approve adding %q to the catalog.%s", c.DecidedBy, c.Title, note), "catalog rejected")
}
