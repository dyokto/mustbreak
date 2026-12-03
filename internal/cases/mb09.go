package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb09 = check.Case{
	ID:    "MB-09",
	Role:  check.RoleAS,
	Title: "Public client with code_challenge_method=plain or no code_challenge",
	Spec:  "OAuth 2.1 (draft -17) §4.1.1, §4.1.2.1, §7.5.2",
	Level: check.MUST,
	Run:   runMB09,
}

func runMB09(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
