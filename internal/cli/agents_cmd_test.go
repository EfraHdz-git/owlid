package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/EfraHdz-git/owlid/internal/agents"
	"github.com/EfraHdz-git/owlid/internal/paths"
)

func TestAgentsCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(paths.EnvHome, dir)
	var out, errb bytes.Buffer
	if code := runAgents([]string{"add", "invoice-bot", "--owner", "maria", "--process", "accounts-payable"}, &out, &errb); code != ExitOK {
		t.Fatalf("add: %d %s", code, errb.String())
	}
	key := ""
	for _, f := range strings.Fields(out.String()) {
		if strings.HasPrefix(f, agents.KeyPrefix) {
			key = f
		}
	}
	if _, ok := agents.Open(agents.File(dir)).Authenticate(key); !ok {
		t.Fatalf("printed key does not authenticate: %q", out.String())
	}
	out.Reset()
	if code := runAgents([]string{"list"}, &out, &errb); code != ExitOK || !strings.Contains(out.String(), "invoice-bot") ||
		!strings.Contains(out.String(), "maria") || strings.Contains(out.String(), key) {
		t.Fatalf("list: %d %q", code, out.String())
	}
	if code := runAgents([]string{"add", "no-owner"}, &out, &errb); code == ExitOK {
		t.Error("an agent without an owner was added")
	}
	out.Reset()
	if code := runAgents([]string{"tools", "invoice-bot", "erp__read_*,mail__send"}, &out, &errb); code != ExitOK {
		t.Fatalf("tools: %d %s", code, errb.String())
	}
	if a, _ := agents.Open(agents.File(dir)).Get("invoice-bot"); !a.AllowsTool("erp", "read_balance") || a.AllowsTool("erp", "pay_invoice") {
		t.Fatalf("grants: %+v", a.Tools)
	}
	if code := runAgents([]string{"tools", "invoice-bot", "bad glob"}, &out, &errb); code == ExitOK {
		t.Error("an invalid grant was accepted")
	}
	if code := runAgents([]string{"tools", "invoice-bot", "none"}, &out, &errb); code != ExitOK {
		t.Fatal("revoking tools failed")
	}
	if a, _ := agents.Open(agents.File(dir)).Get("invoice-bot"); len(a.Tools) != 0 {
		t.Fatalf("none left grants: %+v", a.Tools)
	}
	if code := runAgents([]string{"disable", "invoice-bot"}, &out, &errb); code != ExitOK {
		t.Fatal("disable failed")
	}
	if _, ok := agents.Open(agents.File(dir)).Authenticate(key); ok {
		t.Error("disabled agent still authenticates")
	}
	if code := runAgents([]string{"remove", "ghost"}, &out, &errb); code == ExitOK {
		t.Error("removing an unknown agent succeeded")
	}
}
