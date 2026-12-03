package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb01 = check.Case{
	ID:    "MB-01",
	Role:  check.RoleClient,
	Title: "Protected resource metadata whose resource is not the URL the metadata was derived from",
	Spec:  "RFC 9728 §3.3",
	Level: check.MUST,
	Run:   runMB01,
}

func runMB01(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
