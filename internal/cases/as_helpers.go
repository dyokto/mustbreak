package cases

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/oauth"
	"github.com/kanywst/mustbreak/internal/profile"
)

// endpoints reads the AS metadata and the two endpoints most cases need.
func endpoints(ctx context.Context, t *check.Target) (oauth.Metadata, string, string, error) {
	if t.P.Issuer == "" {
		return nil, "", "", errors.New("no issuer")
	}
	m, err := t.Metadata(ctx)
	if err != nil {
		return nil, "", "", err
	}
	return m, m.String("authorization_endpoint"), m.String("token_endpoint"), nil
}

// anyClient prefers the confidential client: it can legitimately ask for a
// code without PKCE.
func anyClient(p *profile.Profile) *profile.Client {
	if p.ConfidentialClient != nil {
		return p.ConfidentialClient
	}
	return p.PublicClient
}

// errNoCode means the authorization request ran to its end and no code came
// back: a refusal, unlike a transport error on the way.
var errNoCode = errors.New("no code")

// codeFor runs one authorization request for c and returns the code. pkce
// is "S256", "plain" or "" for none; it returns the verifier it used.
func codeFor(ctx context.Context, t *check.Target, authz string, c *profile.Client, pkce string, edit func(url.Values)) (code, verifier string, res oauth.AuthzResult, err error) {
	params := t.AuthzParams(c)
	switch pkce {
	case "S256":
		var challenge string
		verifier, challenge = oauth.PKCE()
		params.Set("code_challenge", challenge)
		params.Set("code_challenge_method", "S256")
	case "plain":
		verifier = oauth.Random(32)
		params.Set("code_challenge", verifier)
		params.Set("code_challenge_method", "plain")
	}
	if edit != nil {
		edit(params)
	}
	res, err = t.Authorize(ctx, authz, params)
	if err != nil {
		return "", verifier, res, err
	}
	if !res.ReachedRedirect(params.Get("redirect_uri")) || res.Code() == "" {
		return "", verifier, res, fmt.Errorf("%w: %s", errNoCode, res.Summary())
	}
	return res.Code(), verifier, res, nil
}

// redeem exchanges a code, adding code_verifier when verifier is not "".
func redeem(ctx context.Context, t *check.Target, token string, c *profile.Client, code, verifier string) (oauth.TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	if c.RedirectURI != "" {
		form.Set("redirect_uri", c.RedirectURI)
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	return oauth.Token(ctx, t.HTTP, token, check.Auth(c), form)
}

// refused reports whether a token response is an OAuth error response.
func refused(r oauth.TokenResponse) bool {
	return r.Status >= 400 && r.Status < 500 && r.AccessToken == ""
}
