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
	type variant struct{ label, tok string }
	vs := []variant{{"garbage token", "mustbreak-" + oauth.Random(24)}}
	if j, err := oauth.ParseUnverified(tok); err == nil {
		vs = append(vs, variant{"claims changed, signature kept", j.Altered("sub", foreignHost)})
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
			vs = append(vs, variant{"same claims and kid, signed with another key", forged})
		}
	} else {
		vs = append(vs, variant{"one character changed", flipMiddle(tok)})
	}
	if t.P.RS.Tokens.Expired != "" {
		vs = append(vs, variant{"expired token", t.P.RS.Tokens.Expired})
	} else {
		r.Add("no rs.tokens.expired in the profile: an expired token is not tried")
	}
	failed := 0
	for _, v := range vs {
		status, err := rsCall(ctx, t, v.tok)
		if err != nil {
			return r.Error("%s: %v", v.label, err)
		}
		if status >= 500 || status == 429 {
			r.Add("%s: HTTP %d", v.label, status)
			return r.Error("%s: HTTP %d, neither served nor refused", v.label, status)
		}
		if rsVerdict(t, &r, v.label, status) {
			failed++
		}
	}
	if failed > 0 {
		return r.Fail("%d of %d invalid tokens were not refused as required", failed, len(vs))
	}
	return r.Pass("all %d invalid tokens were refused", len(vs))
}

// flipMiddle changes one character in the middle, away from the padding bits
// a decoder may ignore at the end.
func flipMiddle(s string) string {
	b := []byte(s)
	i := len(b) / 2
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	return string(b)
}
