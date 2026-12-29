package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/oauth"
)

var mb47 = check.Case{
	ID:    "MB-47",
	Role:  check.RoleClient,
	Title: "ID Token with the wrong nonce, or none",
	Spec:  "OIDC Core §3.1.3.7",
	Level: check.MUST,
	Run:   runMB47,
}

// OIDC Core §3.1.3.7 item 11: a client that sent a nonce MUST find the same
// value in the ID Token. A client that sends none has nothing to compare.
func runMB47(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	az, stop := idTokenReady(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	if az.Nonce == "" {
		return r.Skip("the client sends no nonce, so there is nothing to compare")
	}
	return idTokenRefused(ctx, t, &r, []idTokenAttack{
		{"ID Token with another nonce", map[string]any{"nonce": "mb-" + oauth.Random(8)}},
		{"ID Token without a nonce", map[string]any{"nonce": nil}},
	})
}
