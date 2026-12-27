package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb38 = check.Case{
	ID:    "MB-38",
	Role:  check.RoleAS,
	Title: "The same authorization code redeemed twice",
	Spec:  "RFC 6749 §4.1.2, §10.5",
	Level: check.MUST,
	Run:   runMB38,
}

// RFC 6749 §4.1.2: a code used more than once MUST be denied. Revoking the
// tokens issued from it is a SHOULD, and needs a resource server or
// introspection to see, so it is not checked.
func runMB38(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	c := anyClient(t.P)
	if c == nil {
		return r.Skip("the profile has no client (public_client or confidential_client)")
	}
	_, authz, token, err := endpoints(ctx, t)
	if err != nil {
		return r.Error("metadata: %v", err)
	}
	code, verifier, _, err := codeFor(ctx, t, authz, c, "S256", nil)
	if err != nil {
		return r.Error("could not get a code: %v", err)
	}
	first, err := redeem(ctx, t, token, c, code, verifier)
	if err != nil {
		return r.Error("token request: %v", err)
	}
	r.Add("first use: %s", first)
	if !first.OK() {
		return r.Error("the code could not be redeemed even once (%s); check the client in the profile", first)
	}
	second, err := redeem(ctx, t, token, c, code, verifier)
	if err != nil {
		return r.Error("token request: %v", err)
	}
	r.Add("same code again, same code_verifier: %s", second)
	switch {
	case second.OK():
		return r.Fail("the same authorization code was redeemed twice")
	case !refused(second):
		return r.Error("the second use got %s, neither a token nor a refusal", second)
	}
	return r.Pass("the second use of the code was refused")
}
