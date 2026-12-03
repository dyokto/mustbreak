package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
	"github.com/kanywst/mustbreak/internal/profile"
)

func TestMB03(t *testing.T) {
	tests := []struct {
		name    string
		vuln    fixture.RSVuln
		request string
		want    check.Status
	}{
		{"compliant", fixture.RSVuln{}, "", check.Pass},
		{"compliant over GET", fixture.RSVuln{}, "get", check.Pass},
		{"any audience accepted", fixture.RSVuln{AnyAudience: true}, "", check.Fail},
		{"any audience accepted over GET", fixture.RSVuln{AnyAudience: true}, "get", check.Fail},
		{"valid token not served", fixture.RSVuln{OpaqueRejectAll: true}, "", check.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, p := rsFixture(t, tt.vuln)
			p.RS.Request = tt.request
			expect(t, mb03, newTarget(t, p), tt.want)
		})
	}
}

func TestMB03ResourceIgnored(t *testing.T) {
	as, rs, p := rsFixture(t, fixture.RSVuln{AnyAudience: true})
	as.FixedAud = rs.Resource()
	expect(t, mb03, newTarget(t, p), check.Error)
}

func TestMB03StaticTokens(t *testing.T) {
	_, _, p := rsFixture(t, fixture.RSVuln{})
	tg := newTarget(t, p)
	valid, err := rsToken(t.Context(), tg, "", p.Resource)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsToken(t.Context(), tg, "", "https://elsewhere.example")
	if err != nil {
		t.Fatal(err)
	}
	static := &profile.Profile{Resource: p.Resource}
	static.RS.Tokens = profile.Tokens{Valid: valid, OtherResource: other}
	expect(t, mb03, newTarget(t, static), check.Pass)
}

func TestMB03Skips(t *testing.T) {
	expect(t, mb03, newTarget(t, &profile.Profile{Resource: "http://127.0.0.1:1/mcp"}), check.Skip)
}

// An AS that ignores resource and stamps the RS's configured audience on
// every token makes the RS right to accept the "wrong" one.
func TestMB03ConfiguredAudience(t *testing.T) {
	as, rs, p := rsFixture(t, fixture.RSVuln{})
	as.FixedAud = "api://mcp"
	rs.Config.Audience = "api://mcp"
	expect(t, mb03, newTarget(t, p), check.Error)
}

// 401 is required of an MCP server only; another API may refuse with any
// 4xx.
func TestMB03RefusalStatus(t *testing.T) {
	for _, tt := range []struct {
		request string
		want    check.Status
	}{{"", check.Fail}, {"get", check.Pass}} {
		_, rs, p := rsFixture(t, fixture.RSVuln{})
		rs.Config.RefuseStatus = 403
		p.RS.Request = tt.request
		expect(t, mb03, newTarget(t, p), tt.want)
	}
}
