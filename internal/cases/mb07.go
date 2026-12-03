package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb07 = check.Case{
	ID:    "MB-07",
	Role:  check.RoleAS,
	Title: "Metadata document whose client_id is not its URL",
	Spec:  "CIMD §4",
	Level: check.MUST,
	Run:   runMB07,
}

func runMB07(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
