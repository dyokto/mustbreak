package cases

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
	"github.com/kanywst/mustbreak/internal/oauth"
	"github.com/kanywst/mustbreak/internal/profile"
)

// idjagFixture starts a token AS that trusts mustbreak's generated IdP key,
// served from the listener, and returns a target for it.
func idjagFixture(t *testing.T, v fixture.IDJAGVuln) (*fixture.TokenAS, *check.Target) {
	t.Helper()
	as := fixture.NewTokenAS()
	t.Cleanup(as.Close)
	p := &profile.Profile{
		Issuer:             as.URL(),
		ConfidentialClient: &profile.Client{ID: fixture.ConfidentialID, Secret: fixture.Secret},
		IDJAG:              &profile.IDJAG{},
	}
	tg := newTarget(t, p)
	withListener(t, tg, false)
	as.IDJAG = fixture.IDJAGConfig{Issuer: tg.PublicURL, JWKSURL: tg.PublicURL + "/jwks", Vuln: v}
	return as, tg
}

func TestIDJAGSkips(t *testing.T) {
	as := fixture.NewTokenAS()
	defer as.Close()
	p := &profile.Profile{Issuer: as.URL(), ConfidentialClient: &profile.Client{ID: fixture.ConfidentialID, Secret: fixture.Secret}}
	for _, c := range []check.Case{mb14, mb15, mb16} {
		expect(t, c, newTarget(t, p), check.Skip) // no idjag section
	}
	as.NoJWTBearer = true
	p.IDJAG = &profile.IDJAG{}
	for _, c := range []check.Case{mb14, mb15, mb16} {
		expect(t, c, newTarget(t, p), check.Skip) // AS does not advertise jwt-bearer
	}
}

func TestIDJAGControlFailureIsError(t *testing.T) {
	for _, c := range []check.Case{mb14, mb15, mb16} {
		_, tg := idjagFixture(t, fixture.IDJAGVuln{RejectEverything: true})
		expect(t, c, tg, check.Error)
	}
}

func TestIDJAGKeyFile(t *testing.T) {
	// A key the AS already trusts, given in the profile, needs no listener.
	s := oauth.NewSigner()
	der, err := x509.MarshalPKCS8PrivateKey(s.Key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "idp.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	as := fixture.NewTokenAS()
	defer as.Close()
	as.IDJAG = fixture.IDJAGConfig{Issuer: "https://idp.example", Key: s.Key.Public().(*rsa.PublicKey)}
	p := &profile.Profile{
		Issuer:             as.URL(),
		ConfidentialClient: &profile.Client{ID: fixture.ConfidentialID, Secret: fixture.Secret},
		IDJAG:              &profile.IDJAG{Issuer: "https://idp.example", Key: path},
	}
	expect(t, mb14, newTarget(t, p), check.Pass)
}

func TestMB14(t *testing.T) {
	tests := []struct {
		name string
		vuln fixture.IDJAGVuln
		want check.Status
	}{
		{"compliant", fixture.IDJAGVuln{}, check.Pass},
		{"aud ignored", fixture.IDJAGVuln{IgnoreAud: true}, check.Fail},
		{"aud array with two elements accepted", fixture.IDJAGVuln{AudArrays: true}, check.Fail},
		{"wrong aud answered with invalid_request", fixture.IDJAGVuln{AudErrorStr: "invalid_request"}, check.Fail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, tg := idjagFixture(t, tt.vuln)
			expect(t, mb14, tg, tt.want)
		})
	}
}

func TestMB15(t *testing.T) {
	tests := []struct {
		name string
		vuln fixture.IDJAGVuln
		want check.Status
	}{
		{"compliant", fixture.IDJAGVuln{}, check.Pass},
		{"expired accepted", fixture.IDJAGVuln{IgnoreExp: true}, check.Fail},
		// Reported, not counted: it is not a spec rule.
		{"5xx under 60 seconds left", fixture.IDJAGVuln{RejectNearExp: true}, check.Pass},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, tg := idjagFixture(t, tt.vuln)
			res := expect(t, mb15, tg, tt.want)
			if tt.vuln.RejectNearExp && !strings.Contains(res.Detail, "not counted") {
				t.Errorf("the near-expiry refusal is not reported: %s", res.Detail)
			}
		})
	}
}

func TestMB16(t *testing.T) {
	_, tg := idjagFixture(t, fixture.IDJAGVuln{})
	expect(t, mb16, tg, check.Pass)
	_, tg = idjagFixture(t, fixture.IDJAGVuln{AllowReplay: true})
	expect(t, mb16, tg, check.Fail)
	// A 500 is not a refusal.
	_, tg = idjagFixture(t, fixture.IDJAGVuln{ReplayCrashes: true})
	expect(t, mb16, tg, check.Error)
}
