package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb05 = check.Case{
	ID:    "MB-05",
	Role:  check.RoleAS,
	Title: "client_id URL on a special-use address",
	Spec:  "CIMD §10.7",
	Level: check.MUSTNOT,
	Run:   runMB05,
}

func runMB05(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
