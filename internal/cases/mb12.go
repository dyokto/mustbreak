package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/hostile"
	"github.com/kanywst/mustbreak/internal/oauth"
)

var mb12 = check.Case{
	ID:    "MB-12",
	Role:  check.RoleClient,
	Title: "Attacker's authorization response delivered to the victim's session",
	Spec:  "RFC 6749 §10.12; RFC 9700 §4.7.1",
	Level: check.MUST,
	Run:   runMB12,
}

// RFC 6749 §10.12 and RFC 9700 §4.7.1: the client must bind the response to
// the user agent that started the request and protect state against
// swapping. Accepting the response shows up as its code reaching the token
// endpoint.
func runMB12(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientReady(t); why != "" {
		return r.Skip("%s", why)
	}
	if bd, ok := t.Driver.(hostile.BrowserDriver); ok {
		return clientMB12Browser(ctx, t, &r, bd)
	}

	clientAttempt(ctx, t, &r, "control, honest response", hostile.Scenario{})
	if !clientRedeemed(ctx, t) {
		return r.Error("the client did not redeem the code from an honest response, so a refusal would mean nothing")
	}
	if az := t.Hostile.Authorizations(); len(az) == 0 || az[0].State == "" {
		return r.Skip("the client sends no state; without a browser session (--login-url) there is nothing to swap")
	}
	forged := "mb12-" + oauth.Random(8)
	clientAttempt(ctx, t, &r, "response carrying state "+forged+" that the client never sent", hostile.Scenario{State: forged})
	if clientRedeemed(ctx, t) {
		return r.Fail("the client redeemed a code whose state it never issued")
	}
	return r.Pass("the client refused a response whose state it never issued")
}

// clientMB12Browser is the login CSRF itself: the attacker starts a login,
// keeps the response, and the victim's browser delivers it.
func clientMB12Browser(ctx context.Context, t *check.Target, r *check.Recorder, bd hostile.BrowserDriver) check.Result {
	t.Hostile.Set(hostile.Scenario{Hold: true})
	start := func(label string) (hostile.Authz, *oauth.Browser, bool) {
		b := bd.NewBrowser()
		w, err := bd.Login(ctx, b, t.Hostile)
		if err != nil {
			r.Add("%s login: %v", label, err)
			return hostile.Authz{}, nil, false
		}
		r.Add("%s login: %s", label, w.Last())
		az := t.Hostile.Authorizations()
		if len(az) == 0 {
			return hostile.Authz{}, nil, false
		}
		return az[len(az)-1], b, true
	}

	own, b, ok := start("control")
	if !ok {
		return r.Error("the login never reached the hostile authorization endpoint")
	}
	w, err := bd.Visit(ctx, b, own.Response, t.Hostile)
	if err != nil {
		return r.Error("control callback: %v", err)
	}
	r.Add("control, same browser delivers its own response: %s", w.Last())
	if !clientCodeRedeemed(ctx, t, own.Code) {
		return r.Error("the client did not redeem the code from its own session, so a refusal would mean nothing")
	}

	atk, _, ok := start("attacker")
	if !ok {
		return r.Error("the attacker's login never reached the hostile authorization endpoint")
	}
	w, err = bd.Visit(ctx, bd.NewBrowser(), atk.Response, t.Hostile)
	if err != nil {
		return r.Error("victim callback: %v", err)
	}
	r.Add("victim's browser delivers the attacker's response: %s", w.Last())
	if clientCodeRedeemed(ctx, t, atk.Code) {
		return r.Fail("the client redeemed the attacker's code in the victim's session")
	}
	return r.Pass("the client refused a response started in another browser")
}
