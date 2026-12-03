package cases

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
)

// dropLoginHop sends every request bad() picks to a login hop that drops
// the connection, where the AS would otherwise have handed out a code.
func dropLoginHop(a *fixture.AS, bad func(*http.Request) bool) {
	a.Wrap(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/login-drop" {
				c, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = c.Close()
				}
				return
			}
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			if r.URL.Path == "/authorize" && rec.Code == http.StatusFound && strings.Contains(rec.Header().Get("Location"), "code=") && bad(r) {
				http.Redirect(w, r, "/login-drop", http.StatusFound)
				return
			}
			copyRecorded(w, rec)
		})
	})
}

// loginPage makes the AS end every successful authorization on a 200 page,
// as an AS with a real login form does.
func loginPage(a *fixture.AS) {
	a.Wrap(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			if r.URL.Path == "/authorize" && rec.Code == http.StatusFound && strings.Contains(rec.Header().Get("Location"), "code=") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<form>sign in</form>"))
				return
			}
			copyRecorded(w, rec)
		})
	})
}

func copyRecorded(w http.ResponseWriter, rec *httptest.ResponseRecorder) {
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

// A dropped connection on the way is not a refusal.
func TestTransportErrorIsNotARefusal(t *testing.T) {
	t.Run("MB-09", func(t *testing.T) {
		a := fixture.NewAS(fixture.ASVuln{AllowPlain: true})
		defer a.Close()
		dropLoginHop(a, func(r *http.Request) bool { return r.URL.Query().Get("code_challenge_method") == "plain" })
		expect(t, mb09, newTarget(t, asProfile(a)), check.Error)
	})
	t.Run("MB-11", func(t *testing.T) {
		a := fixture.NewAS(fixture.ASVuln{PrefixRedirect: true})
		defer a.Close()
		dropLoginHop(a, func(r *http.Request) bool { return r.URL.Query().Get("redirect_uri") != fixture.RedirectURI })
		expect(t, mb11, newTarget(t, asProfile(a)), check.Error)
	})
	t.Run("MB-10 downgrade", func(t *testing.T) {
		a := fixture.NewAS(fixture.ASVuln{AllowUnsolicited: true})
		defer a.Close()
		dropLoginHop(a, func(r *http.Request) bool { return r.URL.Query().Get("code_challenge") == "" })
		expect(t, mb10, newTarget(t, asProfile(a)), check.Error)
	})
}

// cimdPageTarget is cimdTarget with an AS that ends on a login page.
func cimdPageTarget(t *testing.T, v fixture.ASVuln) *check.Target {
	t.Helper()
	a := fixture.NewAS(v)
	t.Cleanup(a.Close)
	a.EnableCIMD("localhost")
	loginPage(a)
	tg := newTarget(t, asProfile(a))
	l := withListener(t, tg, true)
	tg.PublicURL = strings.Replace(l.URL(), "127.0.0.1", "localhost", 1)
	return tg
}

// When the valid document ends on a login page, an error status is a
// refusal and another page cannot be read either way.
func TestCIMDLoginPage(t *testing.T) {
	for _, c := range []check.Case{mb07, mb08} {
		expect(t, c, cimdPageTarget(t, fixture.ASVuln{}), check.Pass)
	}
	expect(t, mb07, cimdPageTarget(t, fixture.ASVuln{SkipClientIDCheck: true}), check.Error)
	expect(t, mb08, cimdPageTarget(t, fixture.ASVuln{NoSizeLimit: true}), check.Error)
}
