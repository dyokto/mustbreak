package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
)

// idTokenAttack is one ID Token the client must reject.
type idTokenAttack struct {
	label  string
	claims map[string]any
}

// idTokenReady runs the two attempts every ID Token case needs first: an
// honest login, and one where the ID Token is not a JWT at all. A client that
// gets through the second either never reads the ID Token or shows a refused
// login the same way as a good one, and neither can be judged. The returned
// request is the one from the honest login.
func idTokenReady(ctx context.Context, t *check.Target, r *check.Recorder) (hostile.Authz, *check.Result) {
	stop := func(res check.Result) (hostile.Authz, *check.Result) { return hostile.Authz{}, &res }
	if why := clientReady(t); why != "" {
		return stop(r.Skip("%s", why))
	}
	o := clientAttempt(ctx, t, r, "control, valid ID Token", hostile.Scenario{})
	if !o.OK || !clientIssued(ctx, t) {
		return stop(r.Error("the honest login did not succeed, so a failed one would mean nothing"))
	}
	az := t.Hostile.Authorizations()[0]
	o, res := idTokenAttempt(ctx, t, r, "control, ID Token that is not a JWT", hostile.Scenario{IDTokenRaw: "mb-not-a-jwt"})
	if res != nil {
		return stop(*res)
	}
	if o.OK {
		return stop(r.Skip("an ID Token that is not a JWT changed nothing: the client does not read the ID Token, or a refused login looks like a good one from outside"))
	}
	return az, nil
}

// idTokenAttempt makes the client log in once under sc. The result is set when
// the attempt says nothing about the ID Token.
func idTokenAttempt(ctx context.Context, t *check.Target, r *check.Recorder, label string, sc hostile.Scenario) (hostile.Outcome, *check.Result) {
	if ctx.Err() != nil {
		res := r.Error("%v", ctx.Err())
		return hostile.Outcome{}, &res
	}
	o := clientAttempt(ctx, t, r, label, sc)
	var res check.Result
	switch {
	case !clientIssued(ctx, t):
		res = r.Error("the client never got the ID Token in the attempt %q", label)
	case o.OK:
		return o, nil
	case o.TimedOut:
		res = r.Error(timedOut)
	case o.Unavailable:
		res = r.Error(clientUnavailable)
	default:
		return o, nil
	}
	return o, &res
}

// idTokenRefused sends each attack and fails if the client logged in with any.
func idTokenRefused(ctx context.Context, t *check.Target, r *check.Recorder, attacks []idTokenAttack) check.Result {
	accepted := ""
	var unclear *check.Result
	for _, a := range attacks {
		o, res := idTokenAttempt(ctx, t, r, a.label, hostile.Scenario{IDTokenClaims: a.claims})
		switch {
		case res != nil:
			unclear = res
		case o.OK && accepted == "":
			accepted = a.label
		}
	}
	switch {
	case accepted != "":
		return r.Fail("the client logged in with an %s", accepted)
	case unclear != nil:
		return r.Error("%s", unclear.Detail)
	}
	return r.Pass("the login failed with every ID Token the client must reject")
}
