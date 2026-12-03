package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb16 = check.Case{
	ID:    "MB-16",
	Role:  check.RoleAS,
	Title: "The same ID-JAG presented twice",
	Spec:  "RFC 7523 §3 (item 7)",
	Level: check.MAY,
	Run:   runMB16,
}

func runMB16(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
