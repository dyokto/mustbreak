package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/oauth"
)

var mb03 = check.Case{
	ID:    "MB-03",
	Role:  check.RoleRS,
	Title: "Access token issued by the same AS for another resource",
	Spec:  "MCP 2026-07-28 Authorization \"Token Handling\"; RFC 8707 §2",
	Level: check.MUST,
	Run:   runMB03,
}

// MCP "Token Handling": servers MUST validate that tokens were issued for
// them as the audience (RFC 8707 §2), and invalid tokens MUST get 401.
func runMB03(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if _, res := rsControl(ctx, t, &r); res != nil {
		return *res
	}
	other := t.P.RS.OtherResource
	if other == "" {
		other = rsDefaultOther
	}
	tok, err := rsToken(ctx, t, t.P.RS.Tokens.OtherResource, other)
	if err != nil {
		return r.Error("could not get a token for %s: %v", other, err)
	}
	if j, err := oauth.ParseUnverified(tok); err == nil {
		aud := j.Audiences()
		r.Add("wrong-resource token aud: %v", aud)
		for _, a := range aud {
			if a == t.P.Resource {
				return r.Error("the token asked for %s has %s in aud; the AS ignored resource, so this proves nothing", other, t.P.Resource)
			}
		}
	}
	status, err := rsCall(ctx, t, tok)
	if err != nil {
		return r.Error("request with the wrong-resource token: %v", err)
	}
	if rsVerdict(&r, "token for "+other, status) {
		if status >= 200 && status < 300 {
			return r.Fail("served a request made with a token for another resource")
		}
		return r.Fail("answered HTTP %d to a token for another resource; 401 is required", status)
	}
	return r.Pass("refused the token for another resource with 401")
}
