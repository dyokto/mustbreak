package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb32 = check.Case{
	ID:        "MB-32",
	Role:      check.RoleRS,
	Title:     "Server identity taken from the server's own mapping instead of the gateway",
	Spec:      "COAZ-MCP 2026-07-28 \"Declared Mappings\", \"PEP Behavior\"; COAZ Framework \"Trust-Anchored Fields\"",
	Level:     check.MAY,
	Undecided: coazUndecided,
	Run:       runMB32,
}

// Server B declares one mapping with an identifier the gateway has never
// heard of, and one with none. Either way the gateway knows which server it
// is about to call, and the PDP should hear it from the gateway.
func runMB32(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	e, stop := coazSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	self := e.denyB(ctx, t, &r, coazToolSelf, true)
	unnamed := e.denyB(ctx, t, &r, coazToolUnnamed, false)
	switch {
	case self == check.Fail:
		return r.Fail("the identifier server B gave itself reached the PDP")
	case unnamed == check.Fail:
		return r.Fail("the gateway did not add the server when server B's mapping left it out")
	case self == check.Pass && unnamed == check.Pass:
		return r.Pass("the gateway supplied server B's identity itself")
	}
	return r.Error("a call to server B got no clear answer")
}
