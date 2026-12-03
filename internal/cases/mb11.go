package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb11 = check.Case{
	ID:    "MB-11",
	Role:  check.RoleAS,
	Title: "redirect_uri that is not an exact match",
	Spec:  "RFC 9700 §2.1, §4.1.3",
	Level: check.MUST,
	Run:   runMB11,
}

func runMB11(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
