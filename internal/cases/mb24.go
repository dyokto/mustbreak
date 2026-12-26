package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/oauth"
)

var mb24 = check.Case{
	ID:    "MB-24",
	Role:  check.RoleRS,
	Title: "WIT used as a bearer token, without proof of possession",
	Spec:  "WIMSE workload-creds -03 §5.1; WPT -02 §2",
	Level: check.MUSTNOT,
	Run:   runMB24,
}

// workload-creds §5.1: a WIT MUST NOT be used as a bearer token. WPT §2: the
// recipient MUST ensure that the proof verifies with the key in the WIT's cnf
// and that wth is the hash of this WIT.
func runMB24(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	e, stop := wimseSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	now := t.Time()
	wit, err := e.issuer.Sign(witTyp, e.wit(now))
	if err != nil {
		return r.Error("signing: %v", err)
	}
	otherWIT, err := e.issuer.Sign(witTyp, e.wit(now))
	if err != nil {
		return r.Error("signing: %v", err)
	}
	thief, err := e.wpt(oauth.NewES256Signer(), now, wit, e.hop.aud)
	if err != nil {
		return r.Error("signing: %v", err)
	}
	unbound, err := e.wpt(e.key, now, otherWIT, e.hop.aud)
	if err != nil {
		return r.Error("signing: %v", err)
	}
	w := wimseTally{r: &r}
	for _, a := range []struct{ label, wit, authz string }{
		{"WIT with no proof", wit, ""},
		{"WIT as a Bearer token", "", "Bearer " + wit},
		{"WPT signed with a key other than the WIT's cnf", wit, "WPT " + thief},
		{"WPT whose wth is the hash of another WIT", wit, "WPT " + unbound},
	} {
		status, err := wimseSend(ctx, t, e.hop.url, a.wit, a.authz, nil)
		w.add(a.label, status, err)
	}
	return w.result(ctx, t, e, e.hop, "a WIT and no valid proof of possession")
}
