package cases

import (
	"net/http"
	"testing"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/oauth"
	"github.com/dyokto/mustbreak/internal/profile"
)

// Cases about codes and refresh tokens, each with the knobs that break it.
func TestCodeAndRefreshBinding(t *testing.T) {
	for _, tt := range []struct {
		name string
		c    check.Case
		vuln fixture.ASVuln
		want check.Status
	}{
		{"MB-38 compliant", mb38, fixture.ASVuln{}, check.Pass},
		{"MB-38 code reused", mb38, fixture.ASVuln{ReuseCode: true}, check.Fail},
		{"MB-39 compliant", mb39, fixture.ASVuln{}, check.Pass},
		{"MB-39 any client", mb39, fixture.ASVuln{AnyClientCode: true}, check.Fail},
		{"MB-40 compliant", mb40, fixture.ASVuln{}, check.Pass},
		{"MB-40 compliant, not rotated", mb40, fixture.ASVuln{NoRefreshRotation: true}, check.Pass},
		{"MB-40 any client", mb40, fixture.ASVuln{AnyClientRefresh: true}, check.Fail},
		{"MB-41 compliant", mb41, fixture.ASVuln{}, check.Pass},
		{"MB-41 not rotated", mb41, fixture.ASVuln{NoRefreshRotation: true}, check.Fail},
		{"MB-41 old one kept", mb41, fixture.ASVuln{KeepOldRefresh: true}, check.Fail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := fixture.NewAS(tt.vuln)
			defer a.Close()
			expect(t, tt.c, newTarget(t, asProfile(a)), tt.want)
		})
	}
}

func TestRefreshTokenAvailability(t *testing.T) {
	for _, c := range []check.Case{mb40, mb41} {
		a := fixture.NewAS(fixture.ASVuln{})
		defer a.Close()
		a.RefreshNeedsOffline = true
		expect(t, c, newTarget(t, asProfile(a)), check.Pass)
		b := fixture.NewAS(fixture.ASVuln{})
		defer b.Close()
		b.NoRefresh = true
		expect(t, c, newTarget(t, asProfile(b)), check.Skip)
	}
}

func TestCodeCasesSkip(t *testing.T) {
	for _, c := range []check.Case{mb38, mb39, mb40, mb41} {
		expect(t, c, newTarget(t, &profile.Profile{Issuer: "http://127.0.0.1:1"}), check.Skip)
	}
}

// An overloaded token endpoint has refused nothing.
func TestCodeCasesUnavailable(t *testing.T) {
	for _, c := range []check.Case{mb38, mb39, mb40, mb41} {
		for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
			a := fixture.NewAS(fixture.ASVuln{ReuseCode: true, AnyClientCode: true, AnyClientRefresh: true, NoRefreshRotation: true})
			ok := map[string]int{"MB-38": 1, "MB-39": 2, "MB-40": 2, "MB-41": 2}[c.ID]
			n := 0
			a.Wrap(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/token" {
						if n++; n > ok {
							w.WriteHeader(status)
							return
						}
					}
					next.ServeHTTP(w, r)
				})
			})
			expect(t, c, newTarget(t, asProfile(a)), check.Error)
			a.Close()
		}
	}
}

func TestNotYet(t *testing.T) {
	now := time.Unix(1000, 0)
	s := oauth.NewES256Signer()
	for nbf, want := range map[int64]time.Duration{900: 0, 1000: 0, 1005: 6 * time.Second, 1240: 241 * time.Second} {
		tok, err := s.Sign("", map[string]any{"nbf": nbf})
		if err != nil {
			t.Fatal(err)
		}
		if got := notYet(tok, now); got != want {
			t.Errorf("nbf %d: %s, want %s", nbf, got, want)
		}
	}
	if got := notYet("opaque", now); got != 0 {
		t.Errorf("opaque: %s", got)
	}
}
