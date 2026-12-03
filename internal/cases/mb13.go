package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/hostile"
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
// table makes the metadata flag the source of "supports".
func runMB13(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientReady(t); why != "" {
		return r.Skip("%s", why)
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
	failed := 0
	for _, v := range variants {
		clientAttempt(ctx, t, &r, v.label, v.sc)
		if clientRedeemed(ctx, t) {
			r.Add("%s: code sent to the token endpoint", v.label)
			failed++
		}
	}
	if failed > 0 {
		return r.Fail("the client redeemed the code in %d of %d bad responses", failed, len(variants))
	}
	return r.Pass("the client rejected every response with a wrong or missing iss")
}
