package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/hostile"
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
// sub, the UserInfo values MUST NOT be used. From outside, the only signal
// is whether the login still succeeds, so the case compares the outcome
// with an honest login.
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
	o = clientAttempt(ctx, t, &r, "UserInfo sub mb-mallory, ID Token sub mb-alice", hostile.Scenario{UserinfoSub: "mb-mallory"})
	r.Add("UserInfo calls: %d", t.Hostile.UserinfoCalls())
	if o.OK {
		return r.Fail("the login succeeded with a UserInfo sub that does not match the ID Token (judged from the login outcome)")
	}
	return r.Pass("the login failed when the UserInfo sub did not match (judged from the login outcome)")
}
