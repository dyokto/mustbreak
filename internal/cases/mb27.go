package cases

import (
	"context"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/oauth"
)

var mb27 = check.Case{
	ID:    "MB-27",
	Role:  check.RoleRS,
	Title: "WIT that is expired, from another issuer or for another trust domain",
	Spec:  "WIMSE workload-creds -03 §3, §5.1.3, §9.3.1; identifier -04 §7.3; RFC 7519 §4.1.4",
	Level: check.MUST,
	Run:   runMB27,
}

// workload-creds §3: a WIT MUST be validated only against the anchors of the
// trust domain in its sub. "Another issuer" is a key that is no anchor, under
// the kid of one that is. A wrong iss from the right key is sent too but not
// counted: §5.1.2 does not require validators to use iss.
func runMB27(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	e, stop := wimseSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	scheme, _, path, ok := wimseTrustDomain(e.sub)
	if !ok {
		return r.Error("wimse.workload %q is not a Workload Identifier", e.sub)
	}
	now := t.Time()
	w := wimseTally{r: &r}

	expired := e.wit(now)
	expired["iat"], expired["exp"] = now.Add(-2*time.Hour).Unix(), now.Add(-time.Hour).Unix()
	status, err := e.present(ctx, t, e.hop, e.issuer, expired, nil)
	w.add("WIT that expired an hour ago", status, err)

	rogue := oauth.NewES256Signer()
	if e.issuer.Alg() != rogue.Alg() {
		rogue = oauth.NewSigner()
	}
	rogue.KeyID = e.issuer.KeyID
	status, err = e.present(ctx, t, e.hop, rogue, e.wit(now), nil)
	w.add("WIT signed by an issuer that is no trust anchor", status, err)

	foreign := e.wit(now)
	foreign["sub"] = scheme + "://" + wimseOtherDomain + path
	status, err = e.present(ctx, t, e.hop, e.issuer, foreign, nil)
	w.add("WIT with sub "+foreign["sub"].(string), status, err)

	iss := e.wit(now)
	iss["iss"] = "https://" + wimseOtherDomain
	status, err = e.present(ctx, t, e.hop, e.issuer, iss, nil)
	w.note("trusted key, iss "+iss["iss"].(string), "workload-creds §5.1.2: validators are not required to use iss", status, err)
	return w.result(ctx, t, e, e.hop, "a WIT that must not validate")
}
