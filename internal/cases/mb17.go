package cases

import (
	"context"
	"strings"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/hostile"
	"github.com/kanywst/mustbreak/internal/oauth"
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
// a unique marker in sub, name and email. A failed login passes; a login
// that shows the marker (page, command output, or the ID Token a downstream
// client gets) fails; a login that succeeds without showing anything cannot
// be judged.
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
	o = clientAttempt(ctx, t, &r, "UserInfo sub "+marker+", ID Token sub mb-alice", hostile.Scenario{UserinfoSub: marker})
	if !clientReachedAuthorize(t) {
		return r.Error("the attack attempt never reached the authorization endpoint")
	}
	if !t.WaitFor(ctx, func() bool { return t.Hostile.UserinfoCalls() > 0 }) {
		return r.Error("the client did not call the UserInfo endpoint in the attack attempt")
	}
	switch {
	case !o.OK:
		return r.Pass("the login failed when the UserInfo sub did not match")
	case strings.Contains(o.Output, marker):
		r.Add("%s shows up in what the client returned", marker)
		return r.Fail("the client used UserInfo values whose sub does not match the ID Token")
	}
	return r.Error("the login succeeded but the client showed no user attributes, so whether it used the UserInfo values cannot be seen; make the client print them, or give client.downstream for a client that is itself an AS")
}
