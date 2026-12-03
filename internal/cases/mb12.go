package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb12 = check.Case{
	ID:    "MB-12",
	Role:  check.RoleClient,
	Title: "Attacker's authorization response delivered to the victim's session",
	Spec:  "RFC 6749 §10.12; RFC 9700 §4.7.1",
	Level: check.MUST,
	Run:   runMB12,
}

func runMB12(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
