package gateway

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A company server that runs a program starts only after the developer
// allowed that exact command; a changed command asks again.
func TestCompanyCommandNeedsLocalTrust(t *testing.T) {
	const prog = "owlid-test-program-that-does-not-exist"
	allowed := map[string]string{}
	c := &Company{Trusted: func(server, digest string) bool { return allowed[server] == digest }}
	def := CompanyServer{Name: "jira", Title: "Jira", Command: prog, Args: []string{"--serve"}, Allow: []string{"*"}}
	c.Apply(context.Background(), CompanyCatalog{Version: 1, Servers: []CompanyServer{def}})

	view := c.List().Servers[0]
	if view.Pending == nil || view.Pending.Command != prog || !strings.Contains(view.Error, "owlid mcp trust jira") {
		t.Fatalf("an untrusted program must wait for the developer: %+v", view)
	}

	allowed["jira"] = CommandDigest(prog, []string{"--serve"})
	c.Retry(context.Background())
	view = c.List().Servers[0]
	if view.Pending != nil || strings.Contains(view.Error, "owlid mcp trust") || view.Error == "" {
		t.Fatalf("once allowed, the daemon tries to start it (and here fails to find it): %+v", view)
	}

	// The hub changes the command: the old yes does not cover it.
	def.Args = []string{"--serve", "--and-more"}
	c.Apply(context.Background(), CompanyCatalog{Version: 2, Servers: []CompanyServer{def}})
	if view = c.List().Servers[0]; view.Pending == nil {
		t.Fatalf("a changed command must ask again: %+v", view)
	}
}

// Hub-supplied fields are used literally: no ${VAR} from the developer's
// environment can be sent anywhere through them.
func TestCompanyServerFieldsAreLiteral(t *testing.T) {
	t.Setenv("OWLID_TEST_SECRET", "s3cr3t")
	tr, err := Server{URL: "https://example.invalid/mcp?t=${OWLID_TEST_SECRET}", Literal: true}.Transport()
	if err != nil {
		t.Fatal(err)
	}
	ep := tr.(*mcp.StreamableClientTransport).Endpoint
	if strings.Contains(ep, "s3cr3t") || !strings.Contains(ep, "${OWLID_TEST_SECRET}") {
		t.Fatalf("company URL must not expand the environment: %s", ep)
	}
	// Personal servers (the developer's own mcp.yaml) still expand.
	tr, _ = Server{URL: "https://example.invalid/mcp?t=${OWLID_TEST_SECRET}"}.Transport()
	if ep := tr.(*mcp.StreamableClientTransport).Endpoint; !strings.Contains(ep, "s3cr3t") {
		t.Fatalf("personal servers keep expansion: %s", ep)
	}
}
