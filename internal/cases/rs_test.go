package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/fixture"
	"github.com/kanywst/mustbreak/internal/profile"
)

// rsFixture starts the token AS and an RS with v, and a profile for them.
func rsFixture(t *testing.T, v fixture.RSVuln) (*fixture.TokenAS, *fixture.RS, *profile.Profile) {
	t.Helper()
	as := fixture.NewTokenAS()
	rs := fixture.NewRS(as, v)
	t.Cleanup(func() { rs.Close(); as.Close() })
	p := &profile.Profile{
		Issuer:             as.URL(),
		Resource:           rs.Resource(),
		ConfidentialClient: &profile.Client{ID: fixture.ConfidentialID, Secret: fixture.Secret},
	}
	return as, rs, p
}
