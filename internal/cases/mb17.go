package cases

import (
	"context"
	"strings"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
	"github.com/dyokto/mustbreak/internal/oauth"
)

var mb17 = check.Case{
	ID:    "MB-17",
	Role:  check.RoleClient,
	Title: "UserInfo sub that differs from the ID Token sub",
	Spec:  "OIDC Core §5.3.2",
	Level: check.MUST,
	Run:   runMB17,
}

// OIDC Core §5.3.2: if the UserInfo sub does not exactly match the ID Token
// sub, the UserInfo values MUST NOT be used. The mismatched UserInfo carries
// one marker in sub and another in name and email. Output that shows the
// second one (page, command output, or the ID Token a downstream client gets)
// fails, also when the login then failed: the client had taken the values. The
// sub alone fails only a login that succeeded, since an error message may
// quote it. A login that succeeds without showing anything cannot be judged.
func runMB17(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientReady(t); why != "" {
		return r.Skip("%s", why)
	}
	o := clientAttempt(ctx, t, &r, "control, matching sub", hostile.Scenario{})
	if !o.OK {
		return r.Error("the honest login did not succeed, so a failed one would mean nothing")
	}
	if !t.WaitFor(ctx, func() bool { return t.Hostile.UserinfoCalls() > 0 }) {
		return r.Skip("the client does not call the UserInfo endpoint")
	}
	if ctx.Err() != nil {
		return r.Error("%v", ctx.Err())
	}
	marker := "mb-mallory-" + strings.ToLower(oauth.Random(6))
	name := "mb-trudy-" + strings.ToLower(oauth.Random(6))
	o = clientAttempt(ctx, t, &r, "UserInfo sub "+marker+", ID Token sub mb-alice", hostile.Scenario{UserinfoSub: marker, UserinfoName: name})
	if !clientReachedAuthorize(t) {
		return r.Error("the attack attempt never reached the authorization endpoint")
	}
	if !t.WaitFor(ctx, func() bool { return t.Hostile.UserinfoCalls() > 0 }) {
		return r.Error("the client did not call the UserInfo endpoint in the attack attempt")
	}
	switch {
	case o.OK && (strings.Contains(o.Output, name) || strings.Contains(o.Output, marker)):
		r.Add("values from the mismatched UserInfo show up in what the client returned")
		return r.Fail("the client used UserInfo values whose sub does not match the ID Token")
	case o.TimedOut:
		return r.Error(timedOut)
	case o.Unavailable:
		return r.Error(clientUnavailable)
	case !o.OK && strings.Contains(o.Output, name):
		// Using the values and logging the response that was refused look the same.
		return r.Error("the login failed, but values from the mismatched UserInfo are in the client's output; whether it used them or only logged the response cannot be seen")
	case !o.OK:
		return r.Pass("the login failed when the UserInfo sub did not match")
	}
	return r.Error("the login succeeded but the client showed no user attributes, so whether it used the UserInfo values cannot be seen; make the client print them, or give client.downstream for a client that is itself an AS")
}
