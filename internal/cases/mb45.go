package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb45 = check.Case{
	ID:    "MB-45",
	Role:  check.RoleClient,
	Title: "ID Token from another issuer or for another client",
	Spec:  "OIDC Core §3.1.3.7",
	Level: check.MUST,
	Run:   runMB45,
}

// OIDC Core §3.1.3.7 items 2 and 3: iss MUST exactly match the issuer, and aud
// MUST list the client. An aud that lists the client and a stranger is not
// sent: which audiences a client trusts cannot be seen from outside.
func runMB45(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if _, stop := idTokenReady(ctx, t, &r); stop != nil {
		return *stop
	}
	return idTokenRefused(ctx, t, &r, []idTokenAttack{
		{"ID Token with iss https://other.mustbreak.invalid", map[string]any{"iss": "https://other.mustbreak.invalid"}},
		{"ID Token with aud mb-other-client", map[string]any{"aud": "mb-other-client"}},
	})
}
