package cases

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/profile"
)

// wimseFixture starts a workload with v that trusts mustbreak's key, and a
// second, compliant or not, as its next hop.
func wimseFixture(t *testing.T, v fixture.WorkloadVuln) (*fixture.Workload, *fixture.Workload, *check.Target) {
	t.Helper()
	tg := newTarget(t, &profile.Profile{})
	l := withListener(t, tg, false)
	first := fixture.NewWorkload(l.URL()+"/jwks", v)
	next := fixture.NewWorkload(l.URL()+"/jwks", v)
	t.Cleanup(func() { first.Close(); next.Close() })
	tg.P.WIMSE = &profile.WIMSE{
		URL:      first.URL() + "?q=1",
		Workload: "wimse://" + fixture.TrustDomain + "/mustbreak",
		NextHop:  &profile.Hop{URL: next.URL()},
	}
	return first, next, tg
}

func TestWIMSE(t *testing.T) {
	tests := []struct {
		name string
		vuln fixture.WorkloadVuln
		fail []check.Case // every other WIMSE case passes
	}{
		{"compliant", fixture.WorkloadVuln{}, nil},
		{"WIT header alone", fixture.WorkloadVuln{BearerHeader: true}, []check.Case{mb24}},
		{"WIT as Bearer", fixture.WorkloadVuln{BearerToken: true}, []check.Case{mb24}},
		{"any proof key", fixture.WorkloadVuln{AnyProofKey: true}, []check.Case{mb24}},
		{"wth ignored", fixture.WorkloadVuln{IgnoreWTH: true}, []check.Case{mb24}},
		{"any aud", fixture.WorkloadVuln{AnyAudience: true}, []check.Case{mb25, mb26}},
		{"aud checked against Host", fixture.WorkloadVuln{AudienceByHost: true}, []check.Case{mb25}},
		{"aud checked against X-Forwarded-Host", fixture.WorkloadVuln{AudienceByFwd: true}, []check.Case{mb25}},
		{"path of aud ignored", fixture.WorkloadVuln{IgnorePath: true}, []check.Case{mb25}},
		{"expired WIT", fixture.WorkloadVuln{IgnoreExpiry: true}, []check.Case{mb27}},
		{"any issuer key", fixture.WorkloadVuln{AnyIssuerKey: true}, []check.Case{mb27}},
		{"any trust domain", fixture.WorkloadVuln{AnyTrustDomain: true}, []check.Case{mb27}},
		{"sub that is no URI", fixture.WorkloadVuln{NonURISubject: true}, []check.Case{mb28}},
		{"sub with userinfo", fixture.WorkloadVuln{SubjectUserinfo: true}, []check.Case{mb28}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, tg := wimseFixture(t, tt.vuln)
			for _, c := range []check.Case{mb24, mb25, mb26, mb27, mb28} {
				want := check.Pass
				for _, f := range tt.fail {
					if f.ID == c.ID {
						want = check.Fail
					}
				}
				expect(t, c, tg, want)
			}
		})
	}
}

func TestWIMSEVariants(t *testing.T) {
	all := []check.Case{mb24, mb25, mb26, mb27, mb28}
	t.Run("no wimse section", func(t *testing.T) {
		for _, c := range all {
			expect(t, c, newTarget(t, &profile.Profile{}), check.Skip)
		}
	})
	t.Run("a target that does not trust the key proves nothing", func(t *testing.T) {
		first, _, tg := wimseFixture(t, fixture.WorkloadVuln{})
		first.JWKS = "http://127.0.0.1:1/jwks"
		for _, c := range all {
			expect(t, c, tg, check.Error)
		}
	})
	// 403: whatever stopped the target serving, it was not the attack.
	for _, status := range []int{http.StatusInternalServerError, http.StatusTooManyRequests, http.StatusForbidden} {
		t.Run(http.StatusText(status)+" for everything after the control", func(t *testing.T) {
			for _, c := range []check.Case{mb24, mb25, mb27, mb28} {
				first, _, tg := wimseFixture(t, fixture.WorkloadVuln{})
				first.Config.StatusAfterFirst = status
				expect(t, c, tg, check.Error)
			}
		})
	}
	t.Run("a URL that needs no credentials proves nothing", func(t *testing.T) {
		first, _, tg := wimseFixture(t, fixture.WorkloadVuln{})
		first.Config.Public = true
		for _, c := range all {
			expect(t, c, tg, check.Error)
		}
	})
	t.Run("a proxy that routes on Host", func(t *testing.T) {
		first, _, tg := wimseFixture(t, fixture.WorkloadVuln{AudienceByHost: true})
		first.Config.RouteByHost = true
		res := expect(t, mb25, tg, check.Pass)
		if !strings.Contains(strings.Join(res.Evidence, "\n"), "not asserted, aud with a matching Host") {
			t.Fatalf("Host not marked as unasserted: %v", res.Evidence)
		}
	})
	t.Run("a list of allowed callers may be all there is", func(t *testing.T) {
		first, _, tg := wimseFixture(t, fixture.WorkloadVuln{NonURISubject: true, SubjectUserinfo: true})
		first.Config.OnlyCaller = tg.P.WIMSE.Workload
		if res := expect(t, mb28, tg, check.Pass); !strings.Contains(res.Detail, "may only be comparing sub") {
			t.Fatalf("detail %q", res.Detail)
		}
	})
	t.Run("deployment-specific audience", func(t *testing.T) {
		first, _, tg := wimseFixture(t, fixture.WorkloadVuln{})
		first.Config.Audience, tg.P.WIMSE.Audience = "orders", "orders"
		res := expect(t, mb25, tg, check.Pass)
		if !strings.Contains(strings.Join(res.Evidence, "\n"), "not asserted, aud with another path") {
			t.Fatalf("path not marked as unasserted: %v", res.Evidence)
		}
	})
	t.Run("hops that share an audience", func(t *testing.T) {
		first, next, tg := wimseFixture(t, fixture.WorkloadVuln{})
		first.Config.Audience, tg.P.WIMSE.Audience = "mesh", "mesh"
		next.Config.Audience, tg.P.WIMSE.NextHop.Audience = "mesh", "mesh"
		expect(t, mb26, tg, check.Skip)
	})
	t.Run("no next hop", func(t *testing.T) {
		_, _, tg := wimseFixture(t, fixture.WorkloadVuln{})
		tg.P.WIMSE.NextHop = nil
		expect(t, mb26, tg, check.Skip)
	})
	t.Run("iss is reported, not judged", func(t *testing.T) {
		first, _, tg := wimseFixture(t, fixture.WorkloadVuln{})
		res := expect(t, mb27, tg, check.Pass)
		if !strings.Contains(strings.Join(res.Evidence, "\n"), "not asserted, trusted key, iss") {
			t.Fatalf("iss not marked as unasserted: %v", res.Evidence)
		}
		first.Config.Issuer = tg.PublicURL
		expect(t, mb27, tg, check.Pass)
	})
}
