package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb28 = check.Case{
	ID:    "MB-28",
	Role:  check.RoleRS,
	Title: "WIT whose sub names a user instead of a workload",
	Spec:  "WIMSE workload-creds -03 §5.1.3; identifier -04 §4.1, §7.1",
	Level: check.MUST,
	Run:   runMB28,
}

// workload-creds §5.1.3: sub MUST be a single Workload Identifier, which
// identifier §4.1 makes an absolute URI with a trust domain, a path and no
// user information. A user in the path is well formed, and §4.2 leaves the
// path to the trust domain, so that one is sent but not counted.
func runMB28(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	e, stop := wimseSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	scheme, domain, path, ok := wimseTrustDomain(e.sub)
	if !ok {
		return r.Error("wimse.workload %q is not a Workload Identifier", e.sub)
	}
	send := func(sub string) (int, error) {
		c := e.wit(t.Time())
		c["sub"] = sub
		return e.present(ctx, t, e.hop, e.issuer, c, nil)
	}
	w := wimseTally{r: &r}
	for _, sub := range []string{
		"mb-alice@" + domain,
		scheme + "://mb-alice@" + domain + path,
	} {
		status, err := send(sub)
		w.add("sub "+sub, status, err)
	}
	sub := scheme + "://" + domain + "/user/mb-alice"
	status, err := send(sub)
	w.note("sub "+sub, "identifier §4.2: what a path means is up to the trust domain", status, err)
	res := w.result(ctx, t, e, e.hop, "a user in sub")
	if res.Status == check.Pass && status >= 400 {
		res.Detail += "; a well-formed identifier was refused too, so the target may only be comparing sub with the callers it allows"
	}
	return res
}
