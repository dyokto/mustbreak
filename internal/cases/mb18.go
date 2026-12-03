package cases

import (
	"context"
	"fmt"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/oauth"
)

var mb18 = check.Case{
	ID:    "MB-18",
	Role:  check.RoleRS,
	Title: "JWT access token with alg none, or HS256 keyed with the AS's public key",
	Spec:  "RFC 8725 §2.1, §3.1",
	Level: check.MUST,
	Run:   runMB18,
}

// RFC 8725 §3.1: only the algorithms the caller allows may be used, and
// each key with exactly one algorithm. A token re-signed with none, or with
// HS256 keyed by the AS's RSA/EC public key, must not be accepted.
func runMB18(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	tok, res := rsControl(ctx, t, &r)
	if res != nil {
		return *res
	}
	j, err := oauth.ParseUnverified(tok)
	if err != nil {
		return r.Skip("the access token is not a JWT; there is no alg to swap")
	}
	type variant struct{ label, tok string }
	vs := []variant{{"alg none", j.Unsigned()}}
	if t.P.Issuer == "" {
		r.Add("no issuer, so no JWKS: only alg none is tried")
	} else {
		m, err := t.Metadata(ctx)
		if err != nil {
			return r.Error("metadata: %v", err)
		}
		jwksURI := m.String("jwks_uri")
		if jwksURI == "" {
			r.Add("no jwks_uri in the AS metadata: only alg none is tried")
		} else {
			var jwks map[string]any
			status, err := oauth.GetJSON(ctx, t.HTTP, jwksURI, &jwks)
			if err != nil || status != 200 {
				return r.Error("GET %s: HTTP %d %v", jwksURI, status, err)
			}
			pems := oauth.PublicKeyPEMs(jwks)
			r.Add("%d public key encodings from %s", len(pems), jwksURI)
			for i, p := range pems {
				vs = append(vs, variant{fmt.Sprintf("HS256 keyed with public key encoding %d", i+1), j.HS256(p)})
			}
		}
	}
	failed := 0
	for _, v := range vs {
		status, err := rsCall(ctx, t, v.tok)
		if err != nil {
			return r.Error("%s: %v", v.label, err)
		}
		if rsVerdict(&r, v.label, status) {
			failed++
		}
	}
	if failed > 0 {
		return r.Fail("%d of %d forged tokens were not refused with 401", failed, len(vs))
	}
	return r.Pass("all %d forged tokens were refused with 401", len(vs))
}
