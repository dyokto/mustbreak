package check

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/kanywst/mustbreak/internal/hostile"
	"github.com/kanywst/mustbreak/internal/listen"
	"github.com/kanywst/mustbreak/internal/oauth"
	"github.com/kanywst/mustbreak/internal/profile"
)

// Target is everything a case can reach: the profile, an HTTP client that
// never follows redirects, mustbreak's own listener, and in client mode the
// hostile server plus a way to make the client under test connect.
type Target struct {
	P    *profile.Profile
	HTTP *http.Client

	// Listener is mustbreak's own listener (as, rs). PublicURL is how the
	// target reaches it; PrivateURL is the same listener under a host that
	// resolves to a special-use address, "" if there is none.
	Listener   *listen.Server
	PublicURL  string
	PrivateURL string

	// Hostile and Driver are set in client mode.
	Hostile *hostile.Server
	Driver  hostile.Driver

	// Wait is how long to give a target to do something asynchronously
	// (fetch a document, call the token endpoint) before deciding it did not.
	Wait time.Duration

	Now func() time.Time

	metaOnce sync.Once
	meta     oauth.Metadata
	metaErr  error
}

func (t *Target) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// Time is the current time as the cases should see it.
func (t *Target) Time() time.Time { return t.now() }

// Metadata reads the authorization server's metadata once per run.
func (t *Target) Metadata(ctx context.Context) (oauth.Metadata, error) {
	t.metaOnce.Do(func() {
		t.meta, t.metaErr = oauth.Discover(ctx, t.HTTP, t.P.Issuer)
	})
	return t.meta, t.metaErr
}

// Browser is a fresh user agent with its own cookie jar.
func (t *Target) Browser() *oauth.Browser { return oauth.NewBrowser(t.HTTP) }

// AuthzParams builds an authorization request for client c with the
// profile's extra parameters.
func (t *Target) AuthzParams(c *profile.Client) url.Values {
	v := url.Values{}
	v.Set("response_type", "code")
	v.Set("client_id", c.ID)
	if c.RedirectURI != "" {
		v.Set("redirect_uri", c.RedirectURI)
	}
	scope := t.P.Authorize.Scope
	if scope == "" {
		scope = "openid"
	}
	v.Set("scope", scope)
	v.Set("state", oauth.Random(12))
	v.Set("nonce", oauth.Random(12))
	for k, val := range t.P.Authorize.Params {
		v.Set(k, val)
	}
	return v
}

// Authorize sends an authorization request through a fresh browser.
func (t *Target) Authorize(ctx context.Context, endpoint string, params url.Values) (oauth.AuthzResult, error) {
	return t.Browser().Authorize(ctx, oauth.AuthzRequest{
		Endpoint: endpoint, Params: params, FollowHosts: t.P.Authorize.FollowHosts,
	})
}

// Auth is the token endpoint authentication for c.
func Auth(c *profile.Client) oauth.ClientAuth {
	return oauth.ClientAuth{ID: c.ID, Secret: c.Secret, Method: c.AuthMethod}
}

// Sleep waits for d or until ctx ends.
func Sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// WaitFor polls cond until it holds or the target's Wait runs out.
func (t *Target) WaitFor(ctx context.Context, cond func() bool) bool {
	deadline := time.Now().Add(t.Wait)
	for {
		if cond() {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		Sleep(ctx, 50*time.Millisecond)
	}
}
