package cases

import (
	"context"
	"net/http"
	"net/url"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb37 = check.Case{
	ID:    "MB-37",
	Role:  check.RoleRS,
	Title: "Valid access token in the URI query string",
	Spec:  "OAuth 2.1 (draft -18) §5.1; MCP 2026-07-28 Authorization \"Token Requirements\"",
	Level: check.MUST,
	Run:   runMB37,
}

// OAuth 2.1 §5.1: resource servers MUST ignore access tokens in a URI query
// parameter. RFC 6750 allowed them, so this binds MCP servers, which follow
// OAuth 2.1, and no other API.
func runMB37(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if !rsMCP(t) {
		return r.Skip("RFC 6750 allows a token in the query; only an MCP server is bound by OAuth 2.1 (rs.request is %s)", t.P.RS.Request)
	}
	tok, res := rsControl(ctx, t, &r)
	if res != nil {
		return *res
	}
	if res := rsNeedsToken(ctx, t, &r); res != nil {
		return *res
	}
	u, err := url.Parse(t.P.Resource)
	if err != nil {
		return r.Error("resource %q: %v", t.P.Resource, err)
	}
	q := u.Query()
	q.Set("access_token", tok)
	u.RawQuery = q.Encode()
	c := rsClient(t, "")
	c.URL = u.String()
	resp, err := c.Hello(ctx)
	if err != nil && resp.Status == 0 {
		return r.Error("request with the token in the query: %v", scrub(err, tok))
	}
	r.Add("valid token as access_token in the query, no Authorization header: %s", resp)
	switch {
	case resp.Status >= 200 && resp.Status < 300:
		return r.Fail("the server took the access token from the URI query")
	case resp.Status == http.StatusBadRequest, resp.Status == http.StatusUnauthorized, resp.Status == http.StatusForbidden:
		// Any other 4xx may be about the changed URL, not about the token.
		return r.Pass("the server did not take the access token from the URI query")
	}
	return r.Error("the request got HTTP %d, neither served nor refused", resp.Status)
}
