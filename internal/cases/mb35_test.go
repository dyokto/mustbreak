package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func TestMB35(t *testing.T) {
	for _, tt := range []struct {
		name string
		vuln fixture.RSVuln
		cfg  fixture.RSConfig
		want check.Status
	}{
		{"compliant", fixture.RSVuln{}, fixture.RSConfig{Modern: true}, check.Pass},
		{"headers ignored", fixture.RSVuln{IgnoreHeaders: true}, fixture.RSConfig{Modern: true}, check.Fail},
		{"an older revision", fixture.RSVuln{}, fixture.RSConfig{}, check.Skip},
	} {
		t.Run(tt.name, func(t *testing.T) {
			expect(t, mb35, newTarget(t, openRS(t, tt.vuln, tt.cfg)), tt.want)
		})
	}
}
