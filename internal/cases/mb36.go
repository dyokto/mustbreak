package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/oauth"
)

var mb36 = check.Case{
	ID:    "MB-36",
	Role:  check.RoleRS,
	Title: "Access token that is garbage, altered, signed by someone else or expired",
	Spec:  "MCP 2026-07-28 Authorization \"Token Handling\"; OAuth 2.1 (draft -18) §5.2",
	Level: check.MUST,
	Run:   runMB36,
}

// MCP "Token Handling": invalid or expired tokens MUST receive 401. MB-18
// swaps the algorithm; here the algorithm stays and the signature is wrong.
func runMB36(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	tok, res := rsControl(ctx, t, &r)
	if res != nil {
		return *res
	}
	if res := rsNeedsToken(ctx, t, &r); res != nil {
		return *res
	}
	vs := []rsVariant{{"garbage token", "mustbreak-" + oauth.Random(24)}}
	if j, err := oauth.ParseUnverified(tok); err == nil {
		vs = append(vs, rsVariant{"claims changed, signature kept", j.Altered("sub", foreignHost)})
		// Same header, so a kid lookup finds the real key.
		signer := oauth.NewSigner()
		if j.Header["alg"] == "ES256" {
			signer = oauth.NewES256Signer()
		}
		if j.Header["alg"] == signer.Alg() {
			forged, err := signer.SignHeader(j.Header, j.Claims)
			if err != nil {
				return r.Error("signing: %v", err)
			}
			vs = append(vs, rsVariant{"same claims and kid, signed with another key", forged})
		}
	} else {
		vs = append(vs, rsVariant{"one character changed", flipMiddle(tok)})
	}
	if t.P.RS.Tokens.Expired != "" {
		vs = append(vs, rsVariant{"expired token", t.P.RS.Tokens.Expired})
	} else {
		r.Add("no rs.tokens.expired in the profile: an expired token is not tried")
	}
	failed, unclear := rsTry(ctx, t, &r, vs)
	if failed > 0 {
		return r.Fail("%d of %d invalid tokens were not refused as required", failed, len(vs))
	}
	if unclear != "" {
		return r.Error("%s", unclear)
	}
	return r.Pass("all %d invalid tokens were refused", len(vs))
}

// flipMiddle changes one character in the middle, away from the padding bits
// a decoder may ignore at the end.
func flipMiddle(s string) string {
	b := []byte(s)
	i := len(b) / 2
	// Not the same letter in the other case: hex reads both alike.
	if b[i] == 'A' || b[i] == 'a' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	return string(b)
}
