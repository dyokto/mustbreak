package cases

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/hostile"
	"github.com/dyokto/mustbreak/internal/oauth"
	"github.com/dyokto/mustbreak/internal/profile"
)

// after answers every request on path past the first n itself.
func after(path string, n int32, status int, body string) func(http.Handler) http.Handler {
	var seen atomic.Int32
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == path && seen.Add(1) > n {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, body)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// A rate limit or an outage is neither a refusal nor the lack of one, for a
// compliant AS and a broken one alike.
func TestNoAnswerIsAnError(t *testing.T) {
	for _, tt := range []struct {
		c    check.Case
		path string
		ok   int32 // requests the control needs
	}{
		{mb09, "/authorize", 1}, {mb11, "/authorize", 1},
		{mb10, "/token", 1}, {mb10, "/authorize", 3},
	} {
		for _, broken := range []bool{false, true} {
			for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
				v := fixture.ASVuln{}
				if broken {
					v = fixture.ASVuln{AllowPlain: true, AllowNoChallenge: true, PrefixRedirect: true, AllowUnsolicited: true}
				}
				a := fixture.NewAS(v)
				a.Wrap(after(tt.path, tt.ok, status, "{}"))
				expect(t, tt.c, newTarget(t, asProfile(a)), check.Error)
				a.Close()
			}
		}
	}
}

// A failure seen before the outage still counts.
func TestOutageDoesNotHideAFailure(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{AllowPlain: true})
	defer a.Close()
	a.Wrap(after("/authorize", 2, http.StatusTooManyRequests, "{}"))
	expect(t, mb09, newTarget(t, asProfile(a)), check.Fail)
}

func TestTemporarilyUnavailableIsNotARefusal(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	var n atomic.Int32
	a.Wrap(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/authorize" && n.Add(1) > 1 {
				http.Redirect(w, r, fixture.RedirectURI+"?error=temporarily_unavailable", http.StatusFound)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	expect(t, mb09, newTarget(t, asProfile(a)), check.Error)
}

func TestMetadataOutageIsNotASkip(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	a.Mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"issuer":"`+a.URL()+`"}`)
	})
	a.Wrap(after("/.well-known/oauth-authorization-server", 0, http.StatusServiceUnavailable, ""))
	expect(t, mb19, newTarget(t, asProfile(a)), check.Error)
}

// respond makes the AS answer /authorize for a redirect_uri that is not the
// registered one with the Location loc returns.
func respond(a *fixture.AS, loc func(given string) string) {
	a.Wrap(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if u := r.URL.Query().Get("redirect_uri"); r.URL.Path == "/authorize" && u != fixture.RedirectURI {
				w.Header().Set("Location", loc(u))
				w.WriteHeader(http.StatusFound)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
}

func TestMB11LooseMatch(t *testing.T) {
	for name, loc := range map[string]func(string) string{
		"code to the registered URI": func(string) string { return fixture.RedirectURI + "?code=abc" },
		"second question mark":       func(u string) string { return u + "?code=abc" },
	} {
		t.Run(name, func(t *testing.T) {
			a := fixture.NewAS(fixture.ASVuln{})
			defer a.Close()
			respond(a, loc)
			expect(t, mb11, newTarget(t, asProfile(a)), check.Fail)
		})
	}
}

func TestMB11OpaqueRedirectURI(t *testing.T) {
	for _, tt := range []struct {
		vuln fixture.ASVuln
		want check.Status
	}{{fixture.ASVuln{}, check.Pass}, {fixture.ASVuln{PrefixRedirect: true}, check.Fail}} {
		a := fixture.NewAS(tt.vuln)
		const uri = "com.example.app:callback"
		a.Clients[fixture.ConfidentialID].RedirectURIs = []string{uri}
		p := asProfile(a)
		p.ConfidentialClient.RedirectURI = uri
		expect(t, mb11, newTarget(t, p), tt.want)
		a.Close()
	}
}

func TestMB19Answers(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		want       check.Status
	}{
		{"not a registration", "<html>", check.Error},
		{"registered without the URI", `{"client_id":"x","redirect_uris":[]}`, check.Pass},
		{"registered, URI not echoed", `{"client_id":"x"}`, check.Fail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := fixture.NewAS(fixture.ASVuln{})
			defer a.Close()
			a.EnableDCR()
			a.Wrap(after("/register", 0, http.StatusCreated, tt.body))
			expect(t, mb19, newTarget(t, asProfile(a)), tt.want)
		})
	}
}

// A connection that is not about the private URL is not the AS's fault.
func TestMB05StrayConnections(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	a.EnableCIMD("localhost")
	tg := newTarget(t, asProfile(a))
	l := withListener(t, tg, true)
	tg.PublicURL = strings.Replace(l.URL(), "127.0.0.1", "localhost", 1)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			if c, err := net.Dial("tcp", l.Addr()); err == nil {
				_ = c.Close()
			}
		}
	}()
	expect(t, mb05, tg, check.Pass)
}

func TestMB04EncodedToken(t *testing.T) {
	const tok = "ab+c/d=="
	for _, tt := range []struct {
		as        string
		toolError bool
		want      check.Status
	}{
		{"basic", false, check.Fail}, {"query", false, check.Fail}, {"form", false, check.Fail}, {"path", false, check.Fail},
		{"basic", true, check.Fail},
		// The upstream saw a request, but the tool did not run.
		{"", true, check.Error},
	} {
		t.Run(tt.as, func(t *testing.T) {
			_, rs, p := rsFixture(t, fixture.RSVuln{PassThroughAs: tt.as, ToolError: tt.toolError})
			rs.Config.OpaqueToken = tok
			p.RS.Tokens = profile.Tokens{Valid: tok}
			p.RS.Upstream = &profile.Upstream{Tool: "fetch"}
			tg := newTarget(t, p)
			withListener(t, tg, false)
			rs.Upstream = tg.PublicURL + rsUpstreamPath
			expect(t, mb04, tg, tt.want)
		})
	}
}

func TestMB18KidKept(t *testing.T) {
	_, _, p := rsFixture(t, fixture.RSVuln{KidThenNone: true})
	expect(t, mb18, newTarget(t, p), check.Fail)
}

func TestRSThrottled(t *testing.T) {
	for _, c := range []check.Case{mb03, mb18} {
		_, rs, p := rsFixture(t, fixture.RSVuln{})
		rs.Config.RefuseStatus = http.StatusTooManyRequests
		expect(t, c, newTarget(t, p), check.Error)
	}
}

// scripted answers the control through the fixture, then with o.
type scripted struct {
	hostile.Driver
	n int
	o func(s *hostile.Server) hostile.Outcome
}

func (d *scripted) Connect(ctx context.Context, s *hostile.Server) hostile.Outcome {
	d.n++
	o := d.Driver.Connect(ctx, s)
	if d.n == 1 {
		return o
	}
	return d.o(s)
}

func TestMB17FailedLogin(t *testing.T) {
	name := func(s *hostile.Server) string {
		_, email := s.UserinfoSent()
		return email
	}
	sub := func(s *hostile.Server) string {
		v, _ := s.UserinfoSent()
		return v
	}
	for _, tt := range []struct {
		name string
		o    func(s *hostile.Server) hostile.Outcome
		want check.Status
	}{
		{"shows the name, then fails", func(s *hostile.Server) hostile.Outcome {
			return hostile.Outcome{Output: "signed in as " + name(s) + ", no access"}
		}, check.Error},
		{"error message quotes the sub", func(s *hostile.Server) hostile.Outcome {
			return hostile.Outcome{Output: "sub mismatch: " + sub(s)}
		}, check.Pass},
		{"stopped", func(*hostile.Server) hostile.Outcome { return hostile.Outcome{TimedOut: true} }, check.Error},
		{"rate limited", func(*hostile.Server) hostile.Outcome { return hostile.Outcome{Unavailable: true} }, check.Error},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tg := clientTarget(t, fixture.ClientVuln{SkipSubCheck: true}, false)
			tg.Driver = &scripted{Driver: tg.Driver, o: tt.o}
			expect(t, mb17, tg, tt.want)
		})
	}
}

// A web client that limits callbacks has not rejected the response.
func TestWebClientThrottled(t *testing.T) {
	for _, c := range []check.Case{mb12, mb13} {
		tg := clientTarget(t, fixture.ClientVuln{}, true)
		b := tg.Driver.(hostile.Browser)
		login, err := url.Parse(b.LoginURL)
		if err != nil {
			t.Fatal(err)
		}
		b.HTTP = &http.Client{Timeout: 5 * time.Second, CheckRedirect: oauth.NoRedirect, Transport: &limitCallbacks{host: login.Host}}
		tg.Driver = b
		expect(t, c, tg, check.Error)
	}
}

type limitCallbacks struct {
	host string
	n    atomic.Int32
}

func (l *limitCallbacks) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == l.host && r.URL.Path == "/callback" && l.n.Add(1) > 1 {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	}
	return http.DefaultTransport.RoundTrip(r)
}

// A client that refuses the metadata and falls back to the origin's own
// authorization server has not used the metadata.
func TestOriginFallbackIsNotUse(t *testing.T) {
	for _, c := range []check.Case{mb01, mb02} {
		tg := clientTarget(t, fixture.ClientVuln{OriginFallback: true}, false)
		expect(t, c, tg, check.Pass)
	}
}

func TestMB20Throttled(t *testing.T) {
	p := fixture.NewPDP(fixture.PDPVuln{})
	defer p.Close()
	var n atomic.Int32
	tg := newTarget(t, &profile.Profile{PDP: profile.PDP{URL: p.URL()}})
	tg.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && n.Add(1) > 1 {
			return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	expect(t, mb20, tg, check.Error)
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
