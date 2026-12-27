package cases

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/mcp"
	"github.com/dyokto/mustbreak/internal/oauth"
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

// rsClient is an MCP client for the resource, speaking the revision it was
// last seen to speak.
func rsClient(t *check.Target, tok string) *mcp.Client {
	return &mcp.Client{HTTP: t.HTTP, URL: t.P.Resource, Token: tok, Modern: t.MCPModern}
}

// rsHello says hello to the MCP server in the revision it speaks. A server
// that refuses initialize for a reason other than the token is asked again
// as MCP 2026-07-28, which has no handshake.
func rsHello(ctx context.Context, t *check.Target, tok string) (mcp.Response, error) {
	r, err := rsClient(t, tok).Hello(ctx)
	if t.MCPModern || err != nil || r.Status == http.StatusUnauthorized || (r.Status == http.StatusOK && r.Error == nil) {
		return r, err
	}
	m := &mcp.Client{HTTP: t.HTTP, URL: t.P.Resource, Token: tok, Modern: true}
	if mr, merr := m.Hello(ctx); merr == nil && mr.Status == http.StatusOK && mr.Error == nil {
		t.MCPModern = true
		return mr, nil
	}
	return r, nil
}

// rsCall sends the profile's request to the resource with tok ("" for none)
// and returns the HTTP status.
func rsCall(ctx context.Context, t *check.Target, tok string) (int, error) {
	switch t.P.RS.Request {
	case "", "mcp":
		r, err := rsClient(t, tok).Hello(ctx)
		if err != nil && r.Status == 0 {
			return 0, err
		}
		return r.Status, nil
	case "get":
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.P.Resource, nil)
		if err != nil {
			return 0, err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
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
	if rsMCP(t) {
		// Settles which revision rsCall speaks.
		if _, err := rsHello(ctx, t, tok); err != nil {
			res := r.Error("request with the valid token: %v", err)
			return "", &res
		}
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
//
// unclear is set when the answer is about load, not about the token.
func rsVerdict(t *check.Target, r *check.Recorder, label string, status int) (bad, unclear bool) {
	switch {
	case unavailable(status):
		r.Add("%s: HTTP %d, says nothing about the token", label, status)
		return false, true
	case status == http.StatusUnauthorized:
		r.Add("%s: HTTP 401", label)
		return false, false
	case status >= 200 && status < 300:
		r.Add("%s: HTTP %d, served", label, status)
	case !rsMCP(t) && status >= 400 && status < 500:
		r.Add("%s: HTTP %d, refused (not an MCP server, so 401 is not required)", label, status)
		return false, false
	default:
		r.Add("%s: HTTP %d, not served but not the 401 required", label, status)
	}
	return true, false
}

// rsTry sends each token and counts the ones not refused as required. A
// token that got no clear answer does not hide one that was served.
func rsTry(ctx context.Context, t *check.Target, r *check.Recorder, vs []rsVariant) (failed int, unclear string) {
	for _, v := range vs {
		status, err := rsCall(ctx, t, v.tok)
		if err != nil {
			r.Add("%s: %v", v.label, err)
			unclear = fmt.Sprintf("%s: %v", v.label, err)
			continue
		}
		bad, dunno := rsVerdict(t, r, v.label, status)
		if bad {
			failed++
		}
		if dunno {
			unclear = fmt.Sprintf("%s: HTTP %d, neither served nor refused", v.label, status)
		}
	}
	return failed, unclear
}

type rsVariant struct{ label, tok string }

// rsMCP reports whether the resource is called as an MCP server.
func rsMCP(t *check.Target) bool { return t.P.RS.Request == "" || t.P.RS.Request == "mcp" }

// rsOpen is the control for a case that is not about tokens: an MCP server
// that answers, with a token only when the profile has one.
func rsOpen(ctx context.Context, t *check.Target, r *check.Recorder) (string, *check.Result) {
	stop := func(res check.Result) (string, *check.Result) { return "", &res }
	switch {
	case t.P.Resource == "":
		return stop(r.Skip("no resource to test"))
	case !rsMCP(t):
		return stop(r.Skip("only an MCP server is bound by this; rs.request is %s", t.P.RS.Request))
	}
	tok, err := rsValidToken(ctx, t)
	if err != nil && !errors.Is(err, errRSNoToken) {
		return stop(r.Error("could not get a token for %s: %v", t.P.Resource, err))
	}
	resp, err := rsHello(ctx, t, tok)
	if err != nil && resp.Status == 0 {
		return stop(r.Error("MCP request: %v", err))
	}
	r.Add("control, plain MCP request: %s", resp)
	switch {
	case resp.Status == http.StatusUnauthorized && tok == "":
		return stop(r.Skip("the server asks for a token; set rs.tokens.valid, or issuer and confidential_client"))
	case resp.Status < 200 || resp.Status >= 300 || resp.Error != nil:
		return stop(r.Error("a plain MCP request was not served (%s); check --resource", resp))
	}
	return tok, nil
}

// rsNeedsToken checks that a request without a token is refused. Where it is
// served, whatever a bad token gets says nothing about the token.
func rsNeedsToken(ctx context.Context, t *check.Target, r *check.Recorder) *check.Result {
	status, err := rsCall(ctx, t, "")
	if err != nil {
		res := r.Error("request without a token: %v", err)
		return &res
	}
	r.Add("control, no token: HTTP %d", status)
	if status >= 400 && status < 500 {
		return nil
	}
	res := r.Error("a request without a token got HTTP %d, so the answer does not depend on the token", status)
	return &res
}

// scrub takes tok out of an error, which quotes the URL it was sent to.
func scrub(err error, tok string) string {
	return redact(err.Error(), tok)
}

// redact takes tok out of s, also where it is escaped for a URL.
func redact(s, tok string) string {
	return strings.NewReplacer(url.QueryEscape(tok), "<token>", url.PathEscape(tok), "<token>", tok, "<token>").Replace(s)
}
