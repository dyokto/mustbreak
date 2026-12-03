package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb10 = check.Case{
	ID:    "MB-10",
	Role:  check.RoleAS,
	Title: "Wrong, missing or unsolicited code_verifier",
	Spec:  "RFC 7636 §4.6; RFC 9700 §2.1.1, §4.8.2",
	Level: check.MUST,
	Run:   runMB10,
}

func runMB10(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
