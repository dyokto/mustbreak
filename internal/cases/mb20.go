package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb20 = check.Case{
	ID:    "MB-20",
	Role:  check.RolePDP,
	Title: "Evaluation missing a required attribute; a batch where one item errors",
	Spec:  "AuthZEN Authorization API 1.0 §10.1.1, §10.1.2, §7.2.1",
	Level: check.MUST,
	Run:   runMB20,
}

func runMB20(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
