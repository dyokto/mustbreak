package cases

import (
	"context"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb15 = check.Case{
	ID:    "MB-15",
	Role:  check.RoleAS,
	Title: "Expired ID-JAG, and one with under 60 seconds left",
	Spec:  "ID-JAG §4.4.1; RFC 7523 §3 (item 4)",
	Level: check.MUST,
	Run:   runMB15,
}

// RFC 7523 §3 item 4: the AS MUST reject a JWT whose exp has passed,
// subject to clock skew, and §3.1 makes the error invalid_grant. ID-JAG -06
// §4.4.1 applies RFC 7521 §5.2. The under-60-seconds half is not a spec
// rule: it is the robustness check from cloudflare/workers-oauth-provider#303,
// reported in the detail and the evidence but not counted.
func runMB15(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	env, res := idjagSetup(ctx, t, &r)
	if res != nil {
		return *res
	}
	if res := env.control(ctx, t, &r); res != nil {
		return *res
	}
	now := t.Time()

	expired := env.claims(now)
	expired["iat"] = now.Add(-20 * time.Minute).Unix()
	expired["exp"] = now.Add(-10 * time.Minute).Unix()
	a, err := env.sign(expired)
	if err != nil {
		return r.Error("signing: %v", err)
	}
	tr, err := env.exchange(ctx, t, a)
	if err != nil {
		return r.Error("token request: %v", err)
	}
	r.Add("expired 10 minutes ago: %s", tr)
	if noAnswer(tr.Status, tr.Error) {
		return r.Error("the expired ID-JAG got %s, neither a token nor a refusal", tr)
	}
	expiredOK := !tr.OK() && tr.Error == "invalid_grant"

	near := env.claims(now)
	near["exp"] = now.Add(30 * time.Second).Unix()
	if a, err = env.sign(near); err != nil {
		return r.Error("signing: %v", err)
	}
	if tr, err = env.exchange(ctx, t, a); err != nil {
		return r.Error("token request: %v", err)
	}
	r.Add("30 seconds left: %s", tr)
	nearOK := tr.OK()

	// The near-expiry half is reported but never decides the result: it is
	// not a spec rule, and the case is MUST-level.
	nearNote := "; one with 30 seconds left was exchanged"
	if !nearOK {
		nearNote = "; note: one with 30 seconds left was not exchanged (a robustness check, not a spec rule, so not counted)"
	}
	if !expiredOK {
		return r.Fail("an expired ID-JAG was not refused with invalid_grant%s", nearNote)
	}
	return r.Pass("expired ID-JAG refused with invalid_grant%s", nearNote)
}
