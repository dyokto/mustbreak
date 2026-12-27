package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb14 = check.Case{
	ID:    "MB-14",
	Role:  check.RoleAS,
	Title: "ID-JAG addressed to another authorization server",
	Spec:  "ID-JAG §4.4.1",
	Level: check.MUST,
	Run:   runMB14,
}

// ID-JAG -06 §4.4.1: aud MUST contain this AS's issuer, as a string or an
// array of exactly one element; on a mismatch the AS MUST reject the JWT
// with invalid_grant.
func runMB14(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	env, res := idjagSetup(ctx, t, &r)
	if res != nil {
		return *res
	}
	if res := env.control(ctx, t, &r); res != nil {
		return *res
	}
	variants := []struct {
		label string
		aud   any
	}{
		{"aud is another AS", idjagOtherAS},
		{"aud is an array with this AS and another", []string{env.audience, idjagOtherAS}},
	}
	failed, unclear := 0, ""
	for _, v := range variants {
		c := env.claims(t.Time())
		c["aud"] = v.aud
		a, err := env.sign(c)
		if err != nil {
			return r.Error("signing: %v", err)
		}
		tr, err := env.exchange(ctx, t, a)
		if err != nil {
			return r.Error("token request: %v", err)
		}
		r.Add("%s: %s", v.label, tr)
		if noAnswer(tr.Status, tr.Error) {
			unclear = v.label + ": " + tr.String()
			continue
		}
		if tr.OK() || tr.Error != "invalid_grant" {
			failed++
		}
	}
	if failed > 0 {
		return r.Fail("%d of %d mis-addressed ID-JAGs were not refused with invalid_grant", failed, len(variants))
	}
	if unclear != "" {
		return r.Error("neither a token nor a refusal for %s", unclear)
	}
	return r.Pass("both mis-addressed ID-JAGs were refused with invalid_grant")
}
