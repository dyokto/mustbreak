package cases

import (
	"context"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb46 = check.Case{
	ID:    "MB-46",
	Role:  check.RoleClient,
	Title: "Expired ID Token",
	Spec:  "OIDC Core §3.1.3.7",
	Level: check.MUST,
	Run:   runMB46,
}

// OIDC Core §3.1.3.7 item 9: the current time MUST be before exp. An hour is
// past any leeway for clock skew.
func runMB46(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if _, stop := idTokenReady(ctx, t, &r); stop != nil {
		return *stop
	}
	now := t.Time()
	return idTokenRefused(ctx, t, &r, []idTokenAttack{
		{"ID Token that expired an hour ago", map[string]any{"iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Add(-time.Hour).Unix()}},
	})
}
