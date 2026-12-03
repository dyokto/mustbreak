package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
)

func TestMB09(t *testing.T) {
	tests := []struct {
		name string
		vuln fixture.ASVuln
		want check.Status
	}{
		{"compliant", fixture.ASVuln{}, check.Pass},
		{"plain accepted", fixture.ASVuln{AllowPlain: true}, check.Fail},
		{"no challenge accepted", fixture.ASVuln{AllowNoChallenge: true}, check.Fail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := fixture.NewAS(tt.vuln)
			defer a.Close()
			expect(t, mb09, newTarget(t, asProfile(a)), tt.want)
		})
	}
}

func TestMB09NeedsPublicClient(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	p := asProfile(a)
	p.PublicClient = nil
	expect(t, mb09, newTarget(t, p), check.Skip)
}

func TestMB09ControlFailureIsError(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	p := asProfile(a)
	p.PublicClient.RedirectURI = "https://client.example/other"
	expect(t, mb09, newTarget(t, p), check.Error)
}
