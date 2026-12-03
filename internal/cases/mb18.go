package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb18 = check.Case{
	ID:    "MB-18",
	Role:  check.RoleRS,
	Title: "JWT access token with alg none, or HS256 keyed with the AS's public key",
	Spec:  "RFC 8725 §2.1, §3.1",
	Level: check.MUST,
	Run:   runMB18,
}

func runMB18(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
