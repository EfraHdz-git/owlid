package daemon

import (
	"fmt"
	"slices"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/policy"
)

// OwnerApprover in a policy routes an autonomous agent's escalation to the
// person accountable for that agent (its registered owner).
const OwnerApprover = "@owner"

// resolveOwner turns "@owner" into the agent's owner as one person
// ("@person:maria"), which the hub and the device's own passkey check both
// honor. It reports why the call must be refused when there is no owner to
// ask: a coding agent has none.
func resolveOwner(tc *event.ToolCall, v *policy.Verdict) (refuse string) {
	if !slices.Contains(v.Approvers, OwnerApprover) {
		return ""
	}
	if tc.Principal == nil || tc.Principal.Owner == "" {
		return fmt.Sprintf("Owlid: %s (%s) This needs approval from the agent's owner, and only a registered autonomous agent has one.",
			message(v.Hit), ruleName(v.Hit))
	}
	person := "@" + hub.PersonGroup + tc.Principal.Owner
	out := make([]string, 0, len(v.Approvers))
	for _, g := range v.Approvers {
		if g == OwnerApprover {
			g = person
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	v.Approvers = out
	return ""
}
