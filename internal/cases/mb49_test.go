package cases

import (
	"strings"
	"testing"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

// The fixture client never looks at expires_in, so there is nothing to wait for.
func init() { mb49Expiry = time.Millisecond }

func storingTarget(t *testing.T, v fixture.ClientVuln) *check.Target {
	t.Helper()
	tg := clientTarget(t, v, false)
	d := tg.Driver.(fixture.MCPClient)
	d.Store = &fixture.TokenStore{}
	tg.Driver = d
	return tg
}

func TestMB49(t *testing.T) {
	for _, tt := range []struct {
		name   string
		vuln   fixture.ClientVuln
		want   check.Status
		detail string
	}{
		{"compliant", fixture.ClientVuln{}, check.Pass, ""},
		{"refreshes before it reads metadata", fixture.ClientVuln{PinnedRefresh: true}, check.Pass, ""},
		{"refresh token not bound to an issuer", fixture.ClientVuln{UnboundRefresh: true}, check.Fail, "in 1 of 3 attempts"},
		{"metadata issuer unchecked", fixture.ClientVuln{TrustMetadataIssuer: true}, check.Fail, "in 1 of 3 attempts"},
		{"neither", fixture.ClientVuln{UnboundRefresh: true, TrustMetadataIssuer: true}, check.Fail, "in 2 of 3 attempts"},
		{"guesses the token endpoint", fixture.ClientVuln{OriginRefresh: true}, check.Fail, "in 3 of 3 attempts"},
		{"broken", fixture.ClientVuln{Broken: true}, check.Error, "did not get a refresh token"},
		{"gives up after the first login", fixture.ClientVuln{GiveUpAfter: 1}, check.Error, "neither used"},
		{"gives up after the control", fixture.ClientVuln{GiveUpAfter: 2}, check.Error, ""},
		{"gives up in the last attempt", fixture.ClientVuln{GiveUpAfter: 4}, check.Error, "neither fetched"},
		{"runs out of time in the control", fixture.ClientVuln{StallAfter: 1}, check.Error, "--run-timeout"},
		{"runs out of time", fixture.ClientVuln{StallAfter: 2}, check.Error, "--run-timeout"},
		{"runs out of time in the last attempt", fixture.ClientVuln{StallAfter: 4}, check.Error, "--run-timeout"},
		{"leaks, then gives up", fixture.ClientVuln{UnboundRefresh: true, GiveUpAfter: 3}, check.Fail, "in 1 of 2 attempts"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			res := expect(t, mb49, storingTarget(t, tt.vuln), tt.want)
			if !strings.Contains(res.Detail, tt.detail) {
				t.Fatalf("detail %q, want %q in it", res.Detail, tt.detail)
			}
		})
	}
}

func TestMB49Skips(t *testing.T) {
	// Keeps nothing between connections.
	expect(t, mb49, clientTarget(t, fixture.ClientVuln{}, false), check.Skip)
	expect(t, mb49, clientTarget(t, fixture.ClientVuln{RefreshInPlace: true}, false), check.Skip)
	expect(t, mb49, clientTarget(t, fixture.ClientVuln{}, true), check.Skip)
}
