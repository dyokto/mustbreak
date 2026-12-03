package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb03 = check.Case{
	ID:    "MB-03",
	Role:  check.RoleRS,
	Title: "Access token issued by the same AS for another resource",
	Spec:  "MCP 2026-07-28 Authorization \"Token Handling\"; RFC 8707 §2",
	Level: check.MUST,
	Run:   runMB03,
}

func runMB03(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
