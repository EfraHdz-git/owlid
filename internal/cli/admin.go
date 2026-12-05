package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/hubclient"
	"github.com/EfraHdz-git/owlid/internal/passkey"
	"github.com/EfraHdz-git/owlid/internal/paths"
	"github.com/EfraHdz-git/owlid/internal/trust"
)

const adminUsage = `usage:
  owlid admin sign roster    review the team roster's changes on this machine and sign them with your passkey

Signing here, not in the console, means the hub never controls what you
see: the changes are computed against the roster this machine already
trusts, and the OS passkey prompt signs exactly those bytes.`

func runAdmin(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "sign" || args[1] != "roster" {
		fmt.Fprintln(stderr, adminUsage)
		return ExitUsage
	}
	dir, err := paths.Dir()
	if err != nil {
		fmt.Fprintf(stderr, "owlid admin: %v\n", err)
		return ExitError
	}
	link, err := hubclient.Load(dir)
	if err != nil || link == nil {
		fmt.Fprintln(stderr, "owlid admin: this machine is not linked to a hub (owlid login)")
		return ExitError
	}
	c, err := hubclient.New(link)
	if err != nil {
		fmt.Fprintf(stderr, "owlid admin: %v\n", err)
		return ExitError
	}
	ts, err := trust.Open(dir, link.URL)
	if err != nil {
		fmt.Fprintf(stderr, "owlid admin: %v\n", err)
		return ExitError
	}
	c.UseTrust(ts)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	data, err := c.RosterDraft(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "owlid admin: %v\n", err)
		return ExitError
	}
	var draft hub.Roster
	if json.Unmarshal(data, &draft) != nil || draft.Hub != strings.TrimRight(link.URL, "/") {
		fmt.Fprintln(stderr, "owlid admin: the hub sent a roster for another hub; not signing")
		return ExitError
	}
	pinned := ts.Pinned()
	changes := rosterDiff(pinned, &draft)
	if pinned != nil && len(changes) == 0 {
		fmt.Fprintf(stdout, "the team roster is up to date (v%d); nothing to sign\n", pinned.Version)
		return ExitOK
	}
	if pinned == nil {
		fmt.Fprintln(stdout, "No roster is trusted on this machine yet. The first roster will contain:")
	} else {
		fmt.Fprintf(stdout, "Changes from the roster this machine trusts (v%d) to v%d:\n", pinned.Version, draft.Version)
	}
	for _, l := range changes {
		fmt.Fprintln(stdout, "  "+l)
	}
	ids := signerIDs(pinned, &draft, link.User)
	if len(ids) == 0 {
		fmt.Fprintf(stderr, "owlid admin: %s is not an admin with a passkey in the trusted roster\n", link.User)
		return ExitError
	}
	fmt.Fprint(stdout, "\nSign these changes with your passkey? Only sign what you expected. [y/N] ")
	answer, _ := bufio.NewReader(stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		fmt.Fprintln(stdout, "not signed")
		return ExitOK
	}
	u, _ := url.Parse(link.URL)
	a, err := passkey.Sign(u.Hostname(), strings.TrimRight(link.URL, "/"), hub.RosterChallenge(data), ids)
	if err != nil {
		fmt.Fprintf(stderr, "owlid admin: %v\n", err)
		return ExitError
	}
	if err := c.SignRoster(ctx, data, hub.Assertion{CredentialID: a.CredentialID, ClientDataJSON: a.ClientDataJSON,
		AuthenticatorData: a.AuthenticatorData, Signature: a.Signature}); err != nil {
		fmt.Fprintf(stderr, "owlid admin: %v\n", err)
		return ExitError
	}
	if pinned == nil {
		_ = ts.OpenFirstUse() // the admin just approved this first roster at the prompt
	}
	v, err := c.RefreshRoster(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "owlid admin: signed, but this machine did not pin it: %v\n", err)
		return ExitError
	}
	fmt.Fprintf(stdout, "signed and trusted: team roster v%d\n", v)
	return ExitOK
}

// signerIDs are the passkeys that may sign: the admin's credentials in the
// roster this machine trusts. A passkey the hub added under the admin's
// name (in the draft only) is not offered. With no trusted roster yet, the
// draft's own entry is used (trust on first use, at the admin's prompt).
func signerIDs(pinned, draft *hub.Roster, user string) []string {
	r := pinned
	if r == nil {
		r = draft
	}
	for _, e := range r.Entries {
		if strings.EqualFold(e.User, user) && e.Role == "admin" {
			ids := make([]string, 0, len(e.Credentials))
			for _, c := range e.Credentials {
				ids = append(ids, c.ID)
			}
			return ids
		}
	}
	return nil
}

// rosterDiff describes what changes from old to new, one line each.
func rosterDiff(old, cur *hub.Roster) []string {
	short := func(id string) string {
		if len(id) > 10 {
			return id[:10] + "..."
		}
		return id
	}
	var out []string
	before := map[string]hub.RosterEntry{}
	if old != nil {
		for _, e := range old.Entries {
			before[e.User] = e
		}
	}
	seen := map[string]bool{}
	for _, e := range cur.Entries {
		seen[e.User] = true
		was, ok := before[e.User]
		if !ok {
			out = append(out, fmt.Sprintf("+ %s (%s, %s), %d passkey(s)%s", e.User, e.Display, e.Role, len(e.Credentials), adminMark(e.Role)))
			continue
		}
		if was.Role != e.Role {
			out = append(out, fmt.Sprintf("~ %s: role %s -> %s%s", e.User, was.Role, e.Role, adminMark(e.Role)))
		}
		if !slices.Equal(was.Groups, e.Groups) {
			out = append(out, fmt.Sprintf("~ %s: groups [%s] -> [%s]", e.User, strings.Join(was.Groups, ","), strings.Join(e.Groups, ",")))
		}
		ids := func(cs []hub.RosterCred) map[string]bool {
			m := map[string]bool{}
			for _, c := range cs {
				m[c.ID] = true
			}
			return m
		}
		o, n := ids(was.Credentials), ids(e.Credentials)
		for id := range n {
			if !o[id] {
				out = append(out, fmt.Sprintf("~ %s: new passkey %s%s", e.User, short(id), adminMark(e.Role)))
			}
		}
		for id := range o {
			if !n[id] {
				out = append(out, fmt.Sprintf("~ %s: passkey removed %s", e.User, short(id)))
			}
		}
	}
	for u, e := range before {
		if !seen[u] {
			out = append(out, fmt.Sprintf("- %s (%s) removed", u, e.Role))
		}
	}
	slices.Sort(out)
	return out
}

func adminMark(role string) string {
	if role == "admin" {
		return "   <- can sign rosters and approve anything"
	}
	return ""
}
