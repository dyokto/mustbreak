package cases

import (
	"testing"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/profile"
)

func TestMB36(t *testing.T) {
	for _, tt := range []struct {
		name    string
		vuln    fixture.RSVuln
		request string
		status  int
		want    check.Status
	}{
		{"compliant", fixture.RSVuln{}, "", 0, check.Pass},
		{"compliant over GET", fixture.RSVuln{}, "get", 403, check.Pass},
		{"refused with 403", fixture.RSVuln{}, "", 403, check.Fail},
		{"signature not checked", fixture.RSVuln{SkipSignature: true}, "", 0, check.Fail},
		{"served without a token", fixture.RSVuln{Open: true}, "", 0, check.Error},
		{"valid token not served", fixture.RSVuln{OpaqueRejectAll: true}, "", 0, check.Error},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, rs, p := rsFixture(t, tt.vuln)
			rs.Config.RefuseStatus = tt.status
			p.RS.Request = tt.request
			expect(t, mb36, newTarget(t, p), tt.want)
		})
	}
}

func TestMB36Expired(t *testing.T) {
	for _, tt := range []struct {
		vuln fixture.RSVuln
		want check.Status
	}{{fixture.RSVuln{}, check.Pass}, {fixture.RSVuln{IgnoreExpiry: true}, check.Fail}} {
		as, _, p := rsFixture(t, tt.vuln)
		old, err := as.Signer.Sign("at+jwt", map[string]any{
			"iss": as.URL(), "sub": "x", "aud": p.Resource, "exp": time.Now().Add(-time.Hour).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		p.RS.Tokens = profile.Tokens{Expired: old}
		expect(t, mb36, newTarget(t, p), tt.want)
	}
}

func TestFlipMiddle(t *testing.T) {
	for _, s := range []string{"abcd", "AAAA", "x"} {
		if got := flipMiddle(s); got == s || len(got) != len(s) {
			t.Errorf("flipMiddle(%q) = %q", s, got)
		}
	}
}
