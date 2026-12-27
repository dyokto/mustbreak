package cases

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/oauth"
	"github.com/dyokto/mustbreak/internal/profile"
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
	if noAnswer(res.Walk.Status, res.Params.Get("error")) {
		return "", verifier, res, fmt.Errorf("neither a code nor a refusal: %s", res.Summary())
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
	return r.Status >= 400 && r.Status < 500 && r.AccessToken == "" && !noAnswer(r.Status, r.Error)
}

// noAnswer reports whether an authorization server said nothing about the
// request: a rate limit, a server error, or the OAuth error codes for them
// (RFC 6749 §4.1.2.1). That is neither a refusal nor the lack of one.
func noAnswer(status int, code string) bool {
	return status == http.StatusTooManyRequests || status >= 500 || code == "temporarily_unavailable" || code == "server_error"
}

// unavailable reports a status that comes from load or from a proxy in
// front, for targets whose own 500 may be how they refuse.
func unavailable(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// notYet is how long a token that is a JWT stays unusable because of its
// nbf, 0 for any other token.
func notYet(tok string, now time.Time) time.Duration {
	j, err := oauth.ParseUnverified(tok)
	if err != nil {
		return 0
	}
	nbf, _ := j.Claims["nbf"].(float64)
	// A whole second on top: the AS compares seconds.
	if d := time.Unix(int64(nbf), 0).Sub(now); d > 0 {
		return d + time.Second
	}
	return 0
}

// awaitValid waits until c's refresh token may be used. An early use is
// refused for the time, not for what a case tries, and may revoke the token.
func awaitValid(ctx context.Context, t *check.Target, c *profile.Client, rt string) error {
	wait := notYet(rt, t.Time())
	if wait > 10*time.Second {
		return fmt.Errorf("the refresh token of %s is not valid for another %s (nbf); shorten that, often the access token lifetime, and run again", c.ID, wait.Round(time.Second))
	}
	if wait == 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}

// refresh uses a refresh token as c.
func refresh(ctx context.Context, t *check.Target, token string, c *profile.Client, rt string) (oauth.TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", rt)
	return oauth.Token(ctx, t.HTTP, token, check.Auth(c), form)
}

// refreshTokenFor gets a refresh token for c, "" when the AS issues none. It
// asks with the profile's scope first, and adds offline_access when that got
// none and the AS lists it.
func refreshTokenFor(ctx context.Context, t *check.Target, r *check.Recorder, c *profile.Client) (string, *check.Result) {
	stop := func(format string, args ...any) (string, *check.Result) {
		res := r.Error(format, args...)
		return "", &res
	}
	m, authz, token, err := endpoints(ctx, t)
	if err != nil {
		return stop("metadata: %v", err)
	}
	for _, offline := range []bool{false, true} {
		scope := ""
		code, verifier, _, err := codeFor(ctx, t, authz, c, "S256", func(v url.Values) {
			scope = v.Get("scope")
			if offline {
				scope += " offline_access"
				v.Set("scope", scope)
			}
		})
		if offline && errors.Is(err, errNoCode) {
			// The client may not ask for it: no refresh token, not an error.
			r.Add("%s, scope %q: %v", c.ID, scope, err)
			return "", nil
		}
		if err != nil {
			return stop("could not get a code for %s: %v", c.ID, err)
		}
		tr, err := redeem(ctx, t, token, c, code, verifier)
		if err != nil {
			return stop("token request: %v", err)
		}
		if !tr.OK() {
			return stop("%s could not redeem its code (%s); check it in the profile", c.ID, tr)
		}
		if tr.RefreshToken != "" {
			if err := awaitValid(ctx, t, c, tr.RefreshToken); err != nil {
				return stop("%v", err)
			}
			return tr.RefreshToken, nil
		}
		r.Add("%s, scope %q: no refresh token", c.ID, scope)
		if !m.Has("scopes_supported", "offline_access") || slices.Contains(strings.Fields(scope), "offline_access") {
			break
		}
	}
	return "", nil
}
