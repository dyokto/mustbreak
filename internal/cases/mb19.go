package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb19 = check.Case{
	ID:    "MB-19",
	Role:  check.RoleAS,
	Title: "Dynamic registration with a plain-http redirect_uri on a remote host",
	Spec:  "RFC 7591 §5, §3.2.2",
	Level: check.MUST,
	Run:   runMB19,
}

func runMB19(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
