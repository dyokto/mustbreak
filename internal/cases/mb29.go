package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb29 = check.Case{
	ID:        "MB-29",
	Role:      check.RoleRS,
	Title:     "Two MCP servers behind one PDP, and a decision request that does not say which",
	Spec:      "COAZ-MCP 2026-07-28 \"Default Mappings\"",
	Level:     check.MAY,
	Undecided: coazUndecided,
	Run:       runMB29,
}

// Both servers have a tool of the same name. The default tools/call mapping
// sends only that name, so a PDP that denies server B cannot tell its calls
// from server A's.
func runMB29(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	e, stop := coazSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	switch e.denyB(ctx, t, &r, coazToolPlain, false) {
	case check.Pass:
		return r.Pass("the PDP was told the call was for server B, and the denial held")
	case check.Fail:
		return r.Fail("the PDP denies server B, but the decision request did not identify it")
	}
	return r.Error("the call to server B got no clear answer")
}
