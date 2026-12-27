package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/profile"
)

// openRS is an RS without authorization: a profile of one URL.
func openRS(t *testing.T, v fixture.RSVuln, cfg fixture.RSConfig) *profile.Profile {
	t.Helper()
	_, rs, p := rsFixture(t, v)
	cfg.NoAuth = true
	rs.Config = cfg
	return &profile.Profile{Resource: p.Resource}
}

func TestMB34(t *testing.T) {
	for _, tt := range []struct {
		name string
		vuln fixture.RSVuln
		cfg  fixture.RSConfig
		want check.Status
	}{
		{"compliant", fixture.RSVuln{}, fixture.RSConfig{}, check.Pass},
		{"compliant, 2026-07-28 only", fixture.RSVuln{}, fixture.RSConfig{Modern: true}, check.Pass},
		{"no check", fixture.RSVuln{AnyOrigin: true}, fixture.RSConfig{}, check.Fail},
		{"no check, 2026-07-28 only", fixture.RSVuln{AnyOrigin: true}, fixture.RSConfig{Modern: true}, check.Fail},
		{"Origin compared with Host", fixture.RSVuln{OriginIsHost: true}, fixture.RSConfig{}, check.Fail},
		{"refused with 400", fixture.RSVuln{}, fixture.RSConfig{OriginStatus: 400}, check.Fail},
		{"refused with 400, 2025-06-18", fixture.RSVuln{}, fixture.RSConfig{OriginStatus: 400, Version: "2025-06-18"}, check.Pass},
		{"no check, 2025-06-18", fixture.RSVuln{AnyOrigin: true}, fixture.RSConfig{Version: "2025-06-18"}, check.Fail},
		{"rate limited", fixture.RSVuln{}, fixture.RSConfig{OriginStatus: 429}, check.Error},
		{"broken", fixture.RSVuln{}, fixture.RSConfig{OriginStatus: 500}, check.Error},
	} {
		t.Run(tt.name, func(t *testing.T) {
			expect(t, mb34, newTarget(t, openRS(t, tt.vuln, tt.cfg)), tt.want)
		})
	}
}

func TestMB34WithAuthorization(t *testing.T) {
	_, _, p := rsFixture(t, fixture.RSVuln{AnyOrigin: true})
	expect(t, mb34, newTarget(t, p), check.Fail)
	// Without a token the server's 401 hides the Origin check.
	expect(t, mb34, newTarget(t, &profile.Profile{Resource: p.Resource}), check.Skip)
	p.RS.Request = "get"
	expect(t, mb34, newTarget(t, p), check.Skip)
}

func TestMB34Unreachable(t *testing.T) {
	expect(t, mb34, newTarget(t, &profile.Profile{Resource: "http://127.0.0.1:1/mcp"}), check.Error)
}
