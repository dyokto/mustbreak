package cases

import (
	"context"
	"net/http"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/hostile"
	"github.com/dyokto/mustbreak/internal/profile"
)

// cached connects once for real, then goes straight to the authorization
// endpoint of the server at as.
type cached struct {
	hostile.Driver
	t  *testing.T
	as string
	n  int
}

func (d *cached) Connect(ctx context.Context, s *hostile.Server) hostile.Outcome {
	if d.n++; d.n == 1 {
		return d.Driver.Connect(ctx, s)
	}
	resp, err := http.Get(s.URL() + d.as + "/authorize")
	if err != nil {
		d.t.Error(err)
		return hostile.Outcome{}
	}
	_ = resp.Body.Close()
	return hostile.Outcome{}
}

// A client that kept metadata from an earlier attempt never saw the bad one.
func TestCachedASMetadataIsNotAFailure(t *testing.T) {
	for _, c := range []check.Case{mb42, mb43} {
		for _, as := range []string{clientASPath, attackASPath} {
			tg := clientTarget(t, fixture.ClientVuln{}, false)
			tg.Driver = &cached{Driver: tg.Driver, t: t, as: as}
			expect(t, c, tg, check.Error)
		}
	}
}

// The variant without the slash is a prefix of the registered URI.
func TestMB11RegisteredWithTrailingSlash(t *testing.T) {
	const uri = "https://client.example/callback/"
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	a.Clients[fixture.ConfidentialID].RedirectURIs = []string{uri}
	a.Wrap(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/authorize" && r.URL.Query().Get("redirect_uri") != uri {
				http.Redirect(w, r, uri+"?error=invalid_request", http.StatusFound)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	p := asProfile(a)
	p.ConfidentialClient.RedirectURI = uri
	expect(t, mb11, newTarget(t, p), check.Pass)
}

func TestMB04TokenNotPrinted(t *testing.T) {
	const tok = "secret+token/1"
	_, rs, p := rsFixture(t, fixture.RSVuln{PassThroughAs: "path"})
	rs.Config.OpaqueToken = tok
	p.RS.Tokens = profile.Tokens{Valid: tok}
	p.RS.Upstream = &profile.Upstream{Tool: "fetch"}
	tg := newTarget(t, p)
	withListener(t, tg, false)
	rs.Upstream = tg.PublicURL + rsUpstreamPath
	res := mb04.Run(t.Context(), tg)
	if res.Status != check.Fail {
		t.Fatalf("got %s: %s", res.Status, res.Detail)
	}
	if out := res.Detail + strings.Join(res.Evidence, "\n"); strings.Contains(out, tok) || !strings.Contains(out, "<token>") {
		t.Fatalf("got:\n%s", out)
	}
}

// The token leaks on initialize only; the tool call itself is clean.
func TestMB04LeakOnInitialize(t *testing.T) {
	_, rs, p := rsFixture(t, fixture.RSVuln{})
	p.RS.Upstream = &profile.Upstream{Tool: "fetch"}
	tg := newTarget(t, p)
	withListener(t, tg, false)
	rs.Upstream = tg.PublicURL + rsUpstreamPath
	next := rs.Server.Config.Handler
	sent := false
	rs.Server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := r.Header.Get("Authorization"); h != "" && !sent {
			sent = true
			req, _ := http.NewRequest(http.MethodGet, rs.Upstream, nil)
			req.Header.Set("Authorization", h)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}
		next.ServeHTTP(w, r)
	})
	expect(t, mb04, tg, check.Fail)
}

// The rotated refresh token has an nbf of its own.
func TestMB40RotatedTokenNotYetValid(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{AnyClientRefresh: true})
	defer a.Close()
	a.RefreshNotBefore = time.Second
	expect(t, mb40, newTarget(t, asProfile(a)), check.Fail)
}

func TestMB40OtherClientMayNotRefresh(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{AnyClientRefresh: true})
	defer a.Close()
	a.RefreshOnly = fixture.PublicID
	expect(t, mb40, newTarget(t, asProfile(a)), check.Error)
}

func TestFlipMiddleChangesHex(t *testing.T) {
	for _, s := range []string{"00a00", "00A00", "00b00", "00000"} {
		if got := flipMiddle(s); strings.EqualFold(got, s) {
			t.Errorf("%s became %s", s, got)
		}
	}
}

func TestMB35ControlRefused(t *testing.T) {
	for status, want := range map[int]check.Status{503: check.Error, 401: check.Error, 403: check.Error, 400: check.Skip, 404: check.Skip} {
		tg := newTarget(t, openRS(t, fixture.RSVuln{}, fixture.RSConfig{}))
		base := tg.HTTP.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		tg.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Mcp-Method") == "server/discover" {
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
			}
			return base.RoundTrip(r)
		})
		expect(t, mb35, tg, want)
	}
}

func TestMB35EachMismatch(t *testing.T) {
	for _, tt := range []struct {
		vuln fixture.RSVuln
		cfg  fixture.RSConfig
		want check.Status
	}{
		{fixture.RSVuln{IgnoreVersionHeader: true}, fixture.RSConfig{}, check.Fail},
		{fixture.RSVuln{IgnoreMethodHeader: true}, fixture.RSConfig{}, check.Fail},
		{fixture.RSVuln{OptionalMethod: true}, fixture.RSConfig{}, check.Fail},
		{fixture.RSVuln{}, fixture.RSConfig{HeaderStatus: 422}, check.Fail},
		{fixture.RSVuln{}, fixture.RSConfig{VersionCode: -32600}, check.Fail}, // "Missing session ID"
		{fixture.RSVuln{}, fixture.RSConfig{VersionCode: -32022}, check.Pass},
		{fixture.RSVuln{}, fixture.RSConfig{HeaderCode: -32022}, check.Fail},
		{fixture.RSVuln{}, fixture.RSConfig{HeaderBare: true}, check.Pass},
		{fixture.RSVuln{}, fixture.RSConfig{HeaderStatus: 429}, check.Error},
	} {
		tt.cfg.Modern = true
		expect(t, mb35, newTarget(t, openRS(t, tt.vuln, tt.cfg)), tt.want)
	}
}

// The AS fails on the request with offline_access: nothing is known about
// refresh tokens.
func TestOfflineAccessOutageIsNotASkip(t *testing.T) {
	for _, c := range []check.Case{mb40, mb41} {
		a := fixture.NewAS(fixture.ASVuln{})
		a.RefreshNeedsOffline = true
		a.Wrap(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if path.Base(r.URL.Path) == "authorize" && strings.Contains(r.URL.Query().Get("scope"), "offline_access") {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				next.ServeHTTP(w, r)
			})
		})
		expect(t, c, newTarget(t, asProfile(a)), check.Error)
		a.Close()
	}
}

// The first pair fails, then the AS goes down.
func TestBindingFailureSurvivesAnOutage(t *testing.T) {
	for c, ok := range map[*check.Case]int{&mb39: 3, &mb40: 5} {
		a := fixture.NewAS(fixture.ASVuln{AnyClientCode: true, AnyClientRefresh: true})
		n := 0
		a.Wrap(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					n++
				}
				if n > ok || (c == &mb39 && n == ok && r.URL.Path != "/token") {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				next.ServeHTTP(w, r)
			})
		})
		expect(t, *c, newTarget(t, asProfile(a)), check.Fail)
		a.Close()
	}
}

// The server refuses with 400, then does not say which revision it speaks.
func TestMB34UnknownRevision(t *testing.T) {
	tg := newTarget(t, openRS(t, fixture.RSVuln{}, fixture.RSConfig{OriginStatus: 400}))
	base := tg.HTTP.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	refused := false
	tg.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Origin") != "" {
			refused = true
		} else if refused {
			return &http.Response{StatusCode: 503, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
		}
		return base.RoundTrip(r)
	})
	expect(t, mb34, tg, check.Error)
}

func TestASMetadataCasesClientUnavailable(t *testing.T) {
	for _, c := range []check.Case{mb42, mb43} {
		tg := clientTarget(t, fixture.ClientVuln{}, false)
		tg.Driver = &scripted{Driver: tg.Driver, o: func(*hostile.Server) hostile.Outcome { return hostile.Outcome{Unavailable: true} }}
		expect(t, c, tg, check.Error)
	}
}

// A 404 or 405 may be about the changed URL.
func TestMB37OtherStatusIsUnclear(t *testing.T) {
	for status, want := range map[int]check.Status{400: check.Pass, 401: check.Pass, 404: check.Error, 405: check.Error} {
		_, _, p := rsFixture(t, fixture.RSVuln{})
		tg := newTarget(t, p)
		base := tg.HTTP.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		tg.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Query().Has("access_token") {
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
			}
			return base.RoundTrip(r)
		})
		expect(t, mb37, tg, want)
	}
}
