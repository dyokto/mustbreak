package cases

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
	"github.com/kanywst/mustbreak/internal/listen"
	"github.com/kanywst/mustbreak/internal/oauth"
	"github.com/kanywst/mustbreak/internal/profile"
)

// newTarget builds a Target the way cmd does, with a short Wait.
func newTarget(t *testing.T, p *profile.Profile) *check.Target {
	t.Helper()
	return &check.Target{
		P:    p,
		HTTP: &http.Client{Timeout: 5 * time.Second, CheckRedirect: oauth.NoRedirect},
		Wait: 300 * time.Millisecond,
	}
}

// withListener starts mustbreak's own listener on loopback (plain HTTP
// unless useTLS) and wires it into t.
func withListener(t *testing.T, tg *check.Target, useTLS bool) *listen.Server {
	t.Helper()
	l, err := listen.Start("127.0.0.1:0", useTLS, "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	tg.Listener, tg.PublicURL, tg.PrivateURL = l, l.URL(), l.URL()
	return l
}

// asProfile points a profile at the fixture AS with both clients.
func asProfile(a *fixture.AS) *profile.Profile {
	return &profile.Profile{
		Issuer:             a.URL(),
		PublicClient:       &profile.Client{ID: fixture.PublicID, RedirectURI: fixture.RedirectURI},
		ConfidentialClient: &profile.Client{ID: fixture.ConfidentialID, Secret: fixture.Secret, RedirectURI: fixture.RedirectURI},
	}
}

// expect runs c and checks its status, printing the evidence on a mismatch.
func expect(t *testing.T, c check.Case, tg *check.Target, want check.Status) check.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res := c.Run(ctx, tg)
	if res.Status != want {
		t.Fatalf("%s: got %s (%s), want %s\n  %s", c.ID, res.Status, res.Detail, want, strings.Join(res.Evidence, "\n  "))
	}
	return res
}
