package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb41 = check.Case{
	ID:    "MB-41",
	Role:  check.RoleAS,
	Title: "Public client's refresh token replayed after use",
	Spec:  "RFC 9700 §2.2.2, §4.14.2",
	Level: check.MUST,
	Run:   runMB41,
}

// RFC 9700 §4.14.2: for public clients the AS MUST detect replay, by
// sender-constraining refresh tokens or by rotating them, which invalidates
// the previous one. mustbreak sends no DPoP proof or client certificate, so
// a token it can use is not sender-constrained and has to rotate.
func runMB41(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	c := t.P.PublicClient
	if c == nil {
		return r.Skip("the profile has no public_client")
	}
	_, _, token, err := endpoints(ctx, t)
	if err != nil {
		return r.Error("metadata: %v", err)
	}
	rt, stop := refreshTokenFor(ctx, t, &r, c)
	if stop != nil {
		return *stop
	}
	if rt == "" {
		return r.Skip("the AS issued no refresh token to %s; ask for one with authorize.scope", c.ID)
	}
	first, err := refresh(ctx, t, token, c, rt)
	if err != nil {
		return r.Error("token request: %v", err)
	}
	how := "no new refresh token"
	if first.RefreshToken == rt {
		how = "the same refresh token again"
	} else if first.RefreshToken != "" {
		how = "a new refresh token"
	}
	r.Add("first use: %s, %s", first, how)
	if !first.OK() {
		return r.Error("the refresh token could not be used even once (%s)", first)
	}
	second, err := refresh(ctx, t, token, c, rt)
	if err != nil {
		return r.Error("token request: %v", err)
	}
	r.Add("same refresh token again: %s", second)
	switch {
	case second.OK() && first.RefreshToken != "" && first.RefreshToken != rt:
		return r.Fail("the AS rotated the refresh token but still took the old one right after; if that is a configured grace period, set it to zero and run again")
	case second.OK():
		return r.Fail("the AS does not rotate a public client's refresh token, and took it twice")
	case !refused(second):
		return r.Error("the second use got %s, neither a token nor a refusal", second)
	}
	return r.Pass("the used refresh token was refused")
}
