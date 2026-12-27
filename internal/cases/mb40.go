package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb40 = check.Case{
	ID:    "MB-40",
	Role:  check.RoleAS,
	Title: "Refresh token used by another client",
	Spec:  "RFC 6749 §6, §10.4",
	Level: check.MUST,
	Run:   runMB40,
}

// RFC 6749 §6 and §10.4: the AS MUST keep a refresh token bound to the client
// it was issued to, and check that whenever the client can be told.
func runMB40(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	pairs, stop := clientPairs(t, &r)
	if stop != nil {
		return *stop
	}
	_, _, token, err := endpoints(ctx, t)
	if err != nil {
		return r.Error("metadata: %v", err)
	}
	tried, failed, unclear := 0, 0, ""
	for _, p := range pairs {
		rt, stop := refreshTokenFor(ctx, t, &r, p.owner)
		if stop != nil {
			return *stop
		}
		if rt == "" {
			continue
		}
		// Shows the owner can use it; a rotating AS returns the next one.
		own, err := refresh(ctx, t, token, p.owner, rt)
		if err != nil {
			return r.Error("token request: %v", err)
		}
		r.Add("control, %s refreshes its own token: %s", p.owner.ID, own)
		if !own.OK() {
			return r.Error("%s could not use its own refresh token (%s)", p.owner.ID, own)
		}
		if own.RefreshToken != "" {
			rt = own.RefreshToken
		}
		tr, err := refresh(ctx, t, token, p.other, rt)
		if err != nil {
			return r.Error("token request: %v", err)
		}
		r.Add("refresh token of %s used by %s: %s", p.owner.ID, p.other.ID, tr)
		tried++
		switch {
		case tr.OK():
			failed++
		case !refused(tr):
			unclear = tr.String()
		}
	}
	switch {
	case failed > 0:
		return r.Fail("%d of %d refresh tokens worked for a client they were not issued to", failed, tried)
	case unclear != "":
		return r.Error("the request by the other client got %s, neither a token nor a refusal", unclear)
	case tried == 0:
		return r.Skip("the AS issued no refresh token; ask for one with authorize.scope")
	}
	return r.Pass("no refresh token worked for another client")
}
