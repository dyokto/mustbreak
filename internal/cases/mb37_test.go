package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func TestMB37(t *testing.T) {
	for _, tt := range []struct {
		name    string
		vuln    fixture.RSVuln
		request string
		want    check.Status
	}{
		{"compliant", fixture.RSVuln{}, "", check.Pass},
		{"query token taken", fixture.RSVuln{QueryToken: true}, "", check.Fail},
		{"served without a token", fixture.RSVuln{Open: true}, "", check.Error},
		{"not an MCP server", fixture.RSVuln{QueryToken: true}, "get", check.Skip},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, p := rsFixture(t, tt.vuln)
			p.RS.Request = tt.request
			expect(t, mb37, newTarget(t, p), tt.want)
		})
	}
}

// The other token cases also reach a server without an initialize handshake.
func TestRSModernOnly(t *testing.T) {
	for _, c := range []check.Case{mb03, mb18, mb36, mb37} {
		_, rs, p := rsFixture(t, fixture.RSVuln{})
		rs.Config.Modern = true
		expect(t, c, newTarget(t, p), check.Pass)
	}
}
