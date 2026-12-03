package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb04 = check.Case{
	ID:    "MB-04",
	Role:  check.RoleRS,
	Title: "Client's token passed through to an upstream API",
	Spec:  "MCP 2026-07-28 Authorization, Security Considerations \"Access Token Privilege Restriction\"",
	Level: check.MUSTNOT,
	Run:   runMB04,
}

func runMB04(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
