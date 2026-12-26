package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb26 = check.Case{
	ID:    "MB-26",
	Role:  check.RoleRS,
	Title: "WPT that one hop accepted, replayed at the next hop",
	Spec:  "WIMSE WPT -02 §2, §3.1.7; workload-creds -03 §5.2",
	Level: check.MUST,
	Run:   runMB26,
}

// A hop that forwards the WIT and WPT it received, instead of making its own
// proof, presents a proof whose aud is itself. The next hop MUST refuse it.
// Both hops are real: the first serves the pair, the next one serves a pair
// made for it.
func runMB26(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if t.P.WIMSE != nil && (t.P.WIMSE.NextHop == nil || t.P.WIMSE.NextHop.URL == "") {
		return r.Skip("the profile has no wimse.next_hop")
	}
	e, stop := wimseSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	next := newWimseHop(t.P.WIMSE.NextHop.URL, t.P.WIMSE.NextHop.Audience)
	if next.aud == e.hop.aud {
		return r.Skip("both hops expect the audience %s, so a proof for one is a proof for the other", next.aud)
	}
	if res := e.control(ctx, t, &r, next, "next hop"); res != nil {
		return *res
	}

	wit, err := e.issuer.Sign(witTyp, e.wit(t.Time()))
	if err != nil {
		return r.Error("signing: %v", err)
	}
	wpt, err := e.wpt(e.key, t.Time(), wit, e.hop.aud)
	if err != nil {
		return r.Error("signing: %v", err)
	}
	status, err := wimseSend(ctx, t, e.hop.url, wit, "WPT "+wpt, nil)
	if err != nil {
		return r.Error("first hop: %v", err)
	}
	r.Add("first hop, aud %s: HTTP %d", e.hop.aud, status)
	if status < 200 || status >= 300 {
		return r.Error("the first hop did not serve the pair (HTTP %d), so sending it on is no replay", status)
	}
	w := wimseTally{r: &r}
	status, err = wimseSend(ctx, t, next.url, wit, "WPT "+wpt, nil)
	w.add("the same WIT and WPT at the next hop", status, err)
	return w.result(ctx, t, e, next, "the first hop's proof")
}
