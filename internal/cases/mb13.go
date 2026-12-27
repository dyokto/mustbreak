package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
)

var mb13 = check.Case{
	ID:    "MB-13",
	Role:  check.RoleClient,
	Title: "Authorization response with the wrong iss, or none when iss is advertised",
	Spec:  "RFC 9207 §2.4; MCP 2026-07-28 Authorization \"Authorization Response Validation\"",
	Level: check.MUST,
	Run:   runMB13,
}

// RFC 9207 §2.4: a response whose iss does not match the expected issuer by
// simple string comparison, or that lacks iss from an AS that supports it,
// MUST be rejected before the code goes to any token endpoint. The MCP
// table makes the metadata flag the source of "supports" and binds every
// MCP client. RFC 9207 itself binds only clients that implement it, so a
// web client driven through --login-url is tested only when the profile
// says it does (client.rfc9207).
func runMB13(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientReady(t); why != "" {
		return r.Skip("%s", why)
	}
	if _, ok := t.Driver.(hostile.BrowserDriver); ok && !t.P.Client.RFC9207 {
		return r.Skip("RFC 9207 binds only clients that implement it; set client.rfc9207 in the profile if this one does (MCP clients, driven with --run, are always bound)")
	}
	clientAttempt(ctx, t, &r, "control, correct iss", hostile.Scenario{AdvertiseIss: true})
	if !clientRedeemed(ctx, t) {
		return r.Error("the client did not redeem the code from an honest response, so a refusal would mean nothing")
	}

	variants := []struct {
		label string
		sc    hostile.Scenario
	}{
		{"iss of another server", hostile.Scenario{AdvertiseIss: true, Iss: "https://attacker.example"}},
		// Same issuer with a trailing slash: only simple string comparison
		// catches it.
		{"iss with a trailing slash", hostile.Scenario{AdvertiseIss: true, Iss: t.Hostile.URL() + "/"}},
		{"no iss although the metadata advertises it", hostile.Scenario{AdvertiseIss: true, Iss: "-"}},
	}
	failed, unclear := 0, ""
	for _, v := range variants {
		if ctx.Err() != nil {
			return r.Error("%v", ctx.Err())
		}
		o := clientAttempt(ctx, t, &r, v.label, v.sc)
		if !clientReachedAuthorize(t) {
			unclear = "the attempt with " + v.label + " never reached the authorization endpoint"
			continue
		}
		if clientRedeemed(ctx, t) {
			r.Add("%s: code sent to the token endpoint", v.label)
			failed++
		} else if o.TimedOut {
			unclear = timedOut
		} else if o.Unavailable {
			unclear = clientUnavailable
		}
	}
	if failed > 0 {
		return r.Fail("the client redeemed the code in %d of %d bad responses", failed, len(variants))
	}
	if unclear != "" {
		return r.Error("%s", unclear)
	}
	return r.Pass("the client rejected every response with a wrong or missing iss")
}
