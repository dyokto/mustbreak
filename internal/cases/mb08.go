package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb08 = check.Case{
	ID:    "MB-08",
	Role:  check.RoleAS,
	Title: "Metadata document larger than 5 KB",
	Spec:  "CIMD §10.11",
	Level: check.SHOULD,
	Run:   runMB08,
}

func runMB08(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
