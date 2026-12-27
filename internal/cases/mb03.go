package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/oauth"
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
	valid, res := rsControl(ctx, t, &r)
	if res != nil {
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
	note := ""
	if j, err := oauth.ParseUnverified(tok); err == nil {
		aud := j.Audiences()
		r.Add("wrong-resource token aud: %v", aud)
		for _, a := range aud {
			if a == t.P.Resource {
				return r.Error("the token asked for %s has %s in aud; the AS ignored resource, so this proves nothing", other, t.P.Resource)
			}
		}
		// An AS that ignores resource may put the RS's configured audience
		// in both tokens; then the RS is right to accept it.
		if vj, err := oauth.ParseUnverified(valid); err == nil && sameSet(vj.Audiences(), aud) {
			return r.Error("the token asked for %s has the same aud as the valid one (%v); the AS ignored resource, so this proves nothing", other, aud)
		}
	} else if t.P.RS.Tokens.OtherResource == "" {
		note = "; the token is opaque, so mustbreak could not check the AS honoured resource"
		r.Add("wrong-resource token is opaque: its audience could not be checked")
	}
	status, err := rsCall(ctx, t, tok)
	if err != nil {
		return r.Error("request with the wrong-resource token: %v", err)
	}
	bad, unclear := rsVerdict(t, &r, "token for "+other, status)
	if unclear {
		return r.Error("the wrong-resource token got HTTP %d, neither served nor refused", status)
	}
	if bad {
		if status >= 200 && status < 300 {
			return r.Fail("served a request made with a token for another resource%s", note)
		}
		return r.Fail("answered HTTP %d to a token for another resource; 401 is required%s", status, note)
	}
	return r.Pass("refused the token for another resource%s", note)
}

// sameSet reports whether a and b hold the same values, in any order.
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, v := range a {
		seen[v]++
	}
	for _, v := range b {
		if seen[v] == 0 {
			return false
		}
		seen[v]--
	}
	return true
}
