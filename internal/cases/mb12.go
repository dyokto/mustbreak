package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
	"github.com/dyokto/mustbreak/internal/oauth"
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
// the user agent that started the request, with state or, once it knows the
// AS supports it, with PKCE. The hostile token endpoint checks PKCE the way
// a real AS would, so the case decides by whether the swapped code was
// exchanged for a token.
func runMB12(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientReady(t); why != "" {
		return r.Skip("%s", why)
	}
	if bd, ok := t.Driver.(hostile.BrowserDriver); ok {
		return clientMB12Browser(ctx, t, &r, bd)
	}

	clientAttempt(ctx, t, &r, "control, honest response", hostile.Scenario{})
	if !clientIssued(ctx, t) {
		return r.Error("the client did not get a token from an honest response, so a refusal would mean nothing")
	}
	az := t.Hostile.Authorizations()
	if az[0].Challenge != "" {
		return r.Skip("the client sends a PKCE code_challenge, which protects it against a swapped response (RFC 9700 §4.7.1); a forged state proves nothing here, use --login-url for the two-session test")
	}
	if az[0].State == "" {
		return r.Skip("the client sends neither state nor PKCE; without a browser session (--login-url) there is nothing to swap")
	}
	forged := "mb12-" + oauth.Random(8)
	o := clientAttempt(ctx, t, &r, "response carrying state "+forged+" that the client never sent", hostile.Scenario{State: forged})
	if !clientReachedAuthorize(t) {
		return r.Error("the attack attempt never reached the authorization endpoint")
	}
	if clientIssued(ctx, t) {
		return r.Fail("the client exchanged a code whose state it never issued")
	}
	if o.TimedOut {
		return r.Error(timedOut)
	}
	return r.Pass("the client refused a response whose state it never issued")
}

// clientMB12Browser is the login CSRF itself: the attacker starts a login,
// keeps the response, and the victim's browser delivers it.
func clientMB12Browser(ctx context.Context, t *check.Target, r *check.Recorder, bd hostile.BrowserDriver) check.Result {
	t.Hostile.Set(hostile.Scenario{Hold: true})
	start := func(label string) (hostile.Authz, *oauth.Browser, bool) {
		before := len(t.Hostile.Authorizations())
		b := bd.NewBrowser()
		w, err := bd.Login(ctx, b, t.Hostile)
		if err != nil {
			r.Add("%s login: %v", label, err)
			return hostile.Authz{}, nil, false
		}
		r.Add("%s login: %s", label, w.Last())
		az := t.Hostile.Authorizations()
		if len(az) <= before {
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
	if !clientCodeIssued(ctx, t, own.Code) {
		return r.Error("the client did not get a token for the code from its own session, so a refusal would mean nothing")
	}

	if ctx.Err() != nil {
		return r.Error("%v", ctx.Err())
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
	if clientCodeIssued(ctx, t, atk.Code) {
		return r.Fail("the client exchanged the attacker's code in the victim's session")
	}
	if hostile.Unavailable(w) {
		return r.Error(clientUnavailable)
	}
	return r.Pass("the attacker's code was not exchanged in the victim's session")
}
