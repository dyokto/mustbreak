package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb17 = check.Case{
	ID:    "MB-17",
	Role:  check.RoleClient,
	Title: "UserInfo sub that differs from the ID Token sub",
	Spec:  "OIDC Core §5.3.2",
	Level: check.MUST,
	Run:   runMB17,
}

func runMB17(_ context.Context, _ *check.Target) check.Result {
	return check.Result{Status: check.Skip, Detail: "not implemented yet"}
}
