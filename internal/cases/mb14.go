package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb14 = check.Case{
	ID:    "MB-14",
	Role:  check.RoleAS,
	Title: "ID-JAG addressed to another authorization server",
	Spec:  "ID-JAG §4.4.1",
	Level: check.MUST,
	Run:   runMB14,
}

func runMB14(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
