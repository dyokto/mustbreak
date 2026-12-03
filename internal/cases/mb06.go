package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb06 = check.Case{
	ID:    "MB-06",
	Role:  check.RoleAS,
	Title: "client_id URL that redirects to an internal host",
	Spec:  "CIMD §6",
	Level: check.MUSTNOT,
	Run:   runMB06,
}

func runMB06(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
