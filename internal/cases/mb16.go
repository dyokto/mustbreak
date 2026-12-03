package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb16 = check.Case{
	ID:    "MB-16",
	Role:  check.RoleAS,
	Title: "The same ID-JAG presented twice",
	Spec:  "RFC 7523 §3 (item 7)",
	Level: check.MAY,
	Run:   runMB16,
}

// RFC 7523 §3 item 7: the AS MAY keep the jti values it has seen and refuse
// a replay. A fail here is a finding, not a MUST violation.
func runMB16(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	env, res := idjagSetup(ctx, t, &r)
	if res != nil {
		return *res
	}
	a, err := env.sign(env.claims(t.Time()))
	if err != nil {
		return r.Error("signing: %v", err)
	}
	first, err := env.exchange(ctx, t, a)
	if err != nil {
		return r.Error("token request: %v", err)
	}
	r.Add("first exchange: %s", first)
	if !first.OK() {
		return r.Error("a valid ID-JAG was not exchanged (%s); check the idjag section and that the AS trusts the issuer %s", first, env.issuer)
	}
	second, err := env.exchange(ctx, t, a)
	if err != nil {
		return r.Error("token request: %v", err)
	}
	r.Add("same ID-JAG again: %s", second)
	switch {
	case second.OK():
		return r.Fail("the same ID-JAG was exchanged twice")
	case !refused(second) || second.Error == "":
		return r.Error("the second exchange got %s, neither a token nor an OAuth error", second)
	}
	return r.Pass("the replayed ID-JAG was refused")
}
