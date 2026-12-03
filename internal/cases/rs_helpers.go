package cases

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/mcp"
	"github.com/kanywst/mustbreak/internal/oauth"
)

// rsDefaultOther is the resource a wrong-audience token is asked for when
// the profile names none.
const rsDefaultOther = "https://mustbreak.invalid/other"

// errRSNoToken means the profile gives no token and no way to get one.
var errRSNoToken = errors.New("the profile gives no rs.tokens and no issuer with a confidential_client to get them")

// rsToken returns the profile's static token, or asks the issuer for one
// with client_credentials and resource (RFC 8707 §2).
func rsToken(ctx context.Context, t *check.Target, static, resource string) (string, error) {
	if static != "" {
		return static, nil
	}
	c := t.P.ConfidentialClient
	if t.P.Issuer == "" || c == nil {
		return "", errRSNoToken
	}
	m, err := t.Metadata(ctx)
	if err != nil {
		return "", err
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("resource", resource)
	if t.P.RS.Scope != "" {
		form.Set("scope", t.P.RS.Scope)
	}
	tr, err := oauth.Token(ctx, t.HTTP, m.String("token_endpoint"), check.Auth(c), form)
	if err != nil {
		return "", err
	}
	if !tr.OK() {
		return "", fmt.Errorf("client_credentials for %s: %s", resource, tr)
	}
	return tr.AccessToken, nil
}

// rsValidToken is a token for the resource under test.
func rsValidToken(ctx context.Context, t *check.Target) (string, error) {
	return rsToken(ctx, t, t.P.RS.Tokens.Valid, t.P.Resource)
}

// rsCall sends the profile's request to the resource with tok and returns
// the HTTP status.
func rsCall(ctx context.Context, t *check.Target, tok string) (int, error) {
	switch t.P.RS.Request {
	case "", "mcp":
		c := &mcp.Client{HTTP: t.HTTP, URL: t.P.Resource, Token: tok}
		r, err := c.Call(ctx, "initialize", map[string]any{
			"protocolVersion": mcp.ProtocolVersion,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "mustbreak", "version": "0"},
		}, false)
		if err != nil && r.Status == 0 {
			return 0, err
		}
		return r.Status, nil
	case "get":
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.P.Resource, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := t.HTTP.Do(req)
		if err != nil {
			return 0, err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	}
	return 0, fmt.Errorf("rs.request: want mcp or get, got %q", t.P.RS.Request)
}

// rsControl shows the valid token is served; without that a 401 below
// would say nothing.
func rsControl(ctx context.Context, t *check.Target, r *check.Recorder) (string, *check.Result) {
	if t.P.Resource == "" {
		res := r.Skip("no resource to test")
		return "", &res
	}
	tok, err := rsValidToken(ctx, t)
	if errors.Is(err, errRSNoToken) {
		res := r.Skip("%v", err)
		return "", &res
	}
	if err != nil {
		res := r.Error("could not get a token for %s: %v", t.P.Resource, err)
		return "", &res
	}
	status, err := rsCall(ctx, t, tok)
	if err != nil {
		res := r.Error("request with the valid token: %v", err)
		return "", &res
	}
	r.Add("control, valid token: HTTP %d", status)
	if status < 200 || status >= 300 {
		res := r.Error("the valid token was not served (HTTP %d); check the profile", status)
		return "", &res
	}
	return tok, nil
}

// rsVerdict turns one refused-or-not status into a line and a fail flag.
// An MCP server must answer 401 (MCP "Token Handling": invalid tokens MUST
// receive 401). For any other API (rs.request: get) the specs cited only
// say the token must not be accepted, so any 4xx is a refusal.
func rsVerdict(t *check.Target, r *check.Recorder, label string, status int) bool {
	switch {
	case status == http.StatusUnauthorized:
		r.Add("%s: HTTP 401", label)
		return false
	case status >= 200 && status < 300:
		r.Add("%s: HTTP %d, served", label, status)
	case !rsMCP(t) && status >= 400 && status < 500:
		r.Add("%s: HTTP %d, refused (not an MCP server, so 401 is not required)", label, status)
		return false
	default:
		r.Add("%s: HTTP %d, not served but not the 401 required", label, status)
	}
	return true
}

// rsMCP reports whether the resource is called as an MCP server.
func rsMCP(t *check.Target) bool { return t.P.RS.Request == "" || t.P.RS.Request == "mcp" }
