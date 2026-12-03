package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
	"github.com/kanywst/mustbreak/internal/profile"
)

func pdpTarget(t *testing.T, p *fixture.PDP) *check.Target {
	return newTarget(t, &profile.Profile{PDP: profile.PDP{URL: p.URL()}})
}

func TestMB20(t *testing.T) {
	tests := []struct {
		name string
		vuln fixture.PDPVuln
		want check.Status
	}{
		{"compliant", fixture.PDPVuln{}, check.Pass},
		{"evaluates incomplete requests", fixture.PDPVuln{EvaluateIncomplete: true}, check.Fail},
		{"422 instead of 400", fixture.PDPVuln{MissingStatus: 422}, check.Fail},
		{"broken batch item allowed", fixture.PDPVuln{BatchItemOpen: true}, check.Fail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := fixture.NewPDP(tt.vuln)
			defer p.Close()
			expect(t, mb20, pdpTarget(t, p), tt.want)
		})
	}
}

func TestMB20Variants(t *testing.T) {
	t.Run("whole batch refused with 400 is not fail-open", func(t *testing.T) {
		p := fixture.NewPDP(fixture.PDPVuln{})
		p.RejectBatch = true
		defer p.Close()
		expect(t, mb20, pdpTarget(t, p), check.Pass)
	})
	t.Run("no batch endpoint", func(t *testing.T) {
		p := fixture.NewPDP(fixture.PDPVuln{})
		p.NoBatch = true
		defer p.Close()
		expect(t, mb20, pdpTarget(t, p), check.Pass)
	})
	t.Run("no discovery falls back to default paths", func(t *testing.T) {
		p := fixture.NewPDP(fixture.PDPVuln{BatchItemOpen: true})
		p.NoDiscovery = true
		defer p.Close()
		expect(t, mb20, pdpTarget(t, p), check.Fail)
	})
	t.Run("denied control leaves the batch unchecked", func(t *testing.T) {
		p := fixture.NewPDP(fixture.PDPVuln{})
		defer p.Close()
		tg := pdpTarget(t, p)
		tg.P.PDP.Subject = map[string]any{"type": "user", "id": "mb-bob"}
		expect(t, mb20, tg, check.Error)
	})
	t.Run("a batch that denies everything proves nothing", func(t *testing.T) {
		p := fixture.NewPDP(fixture.PDPVuln{})
		p.BatchDenies = true
		defer p.Close()
		expect(t, mb20, pdpTarget(t, p), check.Error)
	})
	t.Run("discovery for another PDP is not used", func(t *testing.T) {
		p := fixture.NewPDP(fixture.PDPVuln{})
		p.DiscoveryPDP = "http://127.0.0.1:1"
		defer p.Close()
		expect(t, mb20, pdpTarget(t, p), check.Pass)
	})
	t.Run("unreachable PDP is an error", func(t *testing.T) {
		expect(t, mb20, newTarget(t, &profile.Profile{PDP: profile.PDP{URL: "http://127.0.0.1:1"}}), check.Error)
	})
}
