package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
	"github.com/kanywst/mustbreak/internal/profile"
)

func TestMB04(t *testing.T) {
	tests := []struct {
		name     string
		vuln     fixture.RSVuln
		upstream bool
		want     check.Status
	}{
		{"compliant", fixture.RSVuln{}, true, check.Pass},
		{"token passed through", fixture.RSVuln{PassThrough: true}, true, check.Fail},
		{"upstream never called", fixture.RSVuln{}, false, check.Error},
		{"valid token not served", fixture.RSVuln{OpaqueRejectAll: true}, true, check.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, rs, p := rsFixture(t, tt.vuln)
			p.RS.Upstream = &profile.Upstream{Tool: "fetch", Arguments: map[string]any{"q": "x"}}
			tg := newTarget(t, p)
			withListener(t, tg, false)
			if tt.upstream {
				rs.Upstream = tg.PublicURL + rsUpstreamPath
			}
			expect(t, mb04, tg, tt.want)
		})
	}
}

func TestMB04SkipsWithoutTool(t *testing.T) {
	_, _, p := rsFixture(t, fixture.RSVuln{})
	expect(t, mb04, newTarget(t, p), check.Skip)
}
