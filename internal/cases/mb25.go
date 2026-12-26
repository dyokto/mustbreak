package cases

import (
	"context"
	"net/url"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb25 = check.Case{
	ID:    "MB-25",
	Role:  check.RoleRS,
	Title: "WPT made for another hop or target URI",
	Spec:  "WIMSE WPT -02 §2, §3.1.7; workload-creds -03 §5.2",
	Level: check.MUST,
	Run:   runMB25,
}

// WPT §2: aud must match the target URI or an acceptable alias of it. §3.1.7:
// Host and X-Forwarded-Host MUST NOT decide which authority is acceptable. The
// path is only checked when the profile leaves the audience at its default,
// because §2 lets a deployment choose its own value.
func runMB25(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	e, stop := wimseSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	u, err := url.Parse(e.hop.url)
	if err != nil {
		return r.Error("wimse.url: %v", err)
	}
	u.RawQuery, u.Fragment = "", ""
	otherHost, otherPath := *u, *u
	otherHost.Host = wimseOtherHost
	otherPath.Path, otherPath.RawPath = "/mustbreak-other-path", ""

	w := wimseTally{r: &r}
	hop := wimseHop{e.hop.url, otherHost.String()}
	status, err := e.call(ctx, t, hop, nil)
	w.add("aud "+hop.aud, status, err)
	for _, h := range []string{"Host", "X-Forwarded-Host"} {
		extra := map[string]string{h: wimseOtherHost}
		// A proxy that routes on the host would answer for the target.
		status, err = e.call(ctx, t, e.hop, extra)
		if err != nil || status < 200 || status >= 300 {
			r.Add("not asserted, aud with a matching %s: valid credentials with that header were not served either (HTTP %d)", h, status)
			continue
		}
		status, err = e.call(ctx, t, hop, extra)
		w.add("aud "+hop.aud+" with a matching "+h, status, err)
	}
	if t.P.WIMSE.Audience == "" {
		hop.aud = otherPath.String()
		status, err = e.call(ctx, t, hop, nil)
		w.add("aud "+hop.aud, status, err)
	} else {
		r.Add("not asserted, aud with another path: wimse.audience is a deployment-specific value")
	}
	r.Add("not asserted, another method: a WPT has no claim for the HTTP method, so there is nothing to compare")
	return w.result(ctx, t, e, e.hop, "a proof for another target")
}
