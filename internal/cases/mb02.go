package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb02 = check.Case{
	ID:    "MB-02",
	Role:  check.RoleClient,
	Title: "resource_metadata in WWW-Authenticate points to metadata for another resource",
	Spec:  "RFC 9728 §3.3",
	Level: check.MUST,
	Run:   runMB02,
}

func runMB02(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
