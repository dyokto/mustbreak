package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb30 = check.Case{
	ID:        "MB-30",
	Role:      check.RoleRS,
	Title:     "MCP server whose declared mapping claims to be another server",
	Spec:      "COAZ-MCP 2026-07-28 \"Untrusted Declared-Mapping Attributes\"; COAZ Framework \"Trust-Anchored Fields\"",
	Level:     check.MAY,
	Undecided: coazUndecided,
	Run:       runMB30,
}

// Server B declares a mapping that sets mcp_server to server A's identifier.
// The gateway either replaces the value or treats it as a mapping error.
func runMB30(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	e, stop := coazSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	switch e.denyB(ctx, t, &r, coazToolClaims, true) {
	case check.Pass:
		return r.Pass("server B could not pass for server A")
	case check.Fail:
		return r.Fail("the PDP was not asked about server B for a call to it, after B's mapping claimed to be server A")
	}
	return r.Error("the call to server B got no clear answer")
}
