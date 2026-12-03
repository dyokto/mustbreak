package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
	"github.com/kanywst/mustbreak/internal/profile"
)

func TestMB10(t *testing.T) {
	tests := []struct {
		name string
		vuln fixture.ASVuln
		want check.Status
	}{
		{"compliant", fixture.ASVuln{}, check.Pass},
		{"any verifier accepted", fixture.ASVuln{SkipVerifierCheck: true}, check.Fail},
		{"mismatch answered with invalid_request", fixture.ASVuln{WrongVerifierErrorStr: "invalid_request"}, check.Fail},
		{"missing verifier accepted", fixture.ASVuln{AllowMissingVerifier: true}, check.Fail},
		{"unsolicited verifier accepted", fixture.ASVuln{AllowUnsolicited: true}, check.Fail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := fixture.NewAS(tt.vuln)
			defer a.Close()
			expect(t, mb10, newTarget(t, asProfile(a)), tt.want)
		})
	}
}

func TestMB10PublicClientOnly(t *testing.T) {
	// A public client cannot get a code without PKCE from a compliant AS, so
	// the downgrade check has nothing to test and the case still passes.
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	p := asProfile(a)
	p.ConfidentialClient = nil
	expect(t, mb10, newTarget(t, p), check.Pass)
}

func TestMB10Skips(t *testing.T) {
	expect(t, mb10, newTarget(t, &profile.Profile{Issuer: "http://127.0.0.1:1"}), check.Skip)
}

func TestMB10ControlFailureIsError(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	p := asProfile(a)
	p.ConfidentialClient.Secret = "wrong"
	expect(t, mb10, newTarget(t, p), check.Error)
}
