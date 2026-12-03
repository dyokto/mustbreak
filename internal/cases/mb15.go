package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb15 = check.Case{
	ID:    "MB-15",
	Role:  check.RoleAS,
	Title: "Expired ID-JAG, and one with under 60 seconds left",
	Spec:  "ID-JAG §4.4.1; RFC 7523 §3 (item 4)",
	Level: check.MUST,
	Run:   runMB15,
}

func runMB15(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
