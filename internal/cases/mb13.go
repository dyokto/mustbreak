package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb13 = check.Case{
	ID:    "MB-13",
	Role:  check.RoleClient,
	Title: "Authorization response with the wrong iss, or none when iss is advertised",
	Spec:  "RFC 9207 §2.4; MCP 2026-07-28 Authorization \"Authorization Response Validation\"",
	Level: check.MUST,
	Run:   runMB13,
}

func runMB13(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
