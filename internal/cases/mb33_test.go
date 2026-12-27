package cases

import (
	"strings"
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func registeredTarget(t *testing.T, v fixture.ClientVuln) *check.Target {
	t.Helper()
	tg := clientTarget(t, v, false)
	d := tg.Driver.(fixture.MCPClient)
	d.Registered = true
	tg.Driver = d
	return tg
}

func TestMB33(t *testing.T) {
	for _, tt := range []struct {
		name   string
		vuln   fixture.ClientVuln
		want   check.Status
		detail string
	}{
		{"compliant", fixture.ClientVuln{}, check.Pass, ""},
		{"issuer unset", fixture.ClientVuln{UnboundSecret: true}, check.Fail, "in 1 of 2 attempts; the command does not pass {issuer}"},
		{"metadata issuer unchecked", fixture.ClientVuln{TrustMetadataIssuer: true}, check.Fail, "in 1 of 2 attempts"},
		{"neither", fixture.ClientVuln{UnboundSecret: true, TrustMetadataIssuer: true}, check.Fail, "in 2 of 2 attempts"},
		{"broken", fixture.ClientVuln{Broken: true}, check.Error, ""},
		{"gives up after the control", fixture.ClientVuln{GiveUpAfter: 1}, check.Error, "never fetched"},
		{"guesses the token endpoint", fixture.ClientVuln{OriginToken: true}, check.Fail, "in 1 of 2 attempts"},
		{"goes to its own issuer", fixture.ClientVuln{IgnoreNamedAS: true}, check.Pass, ""},
		{"runs out of time", fixture.ClientVuln{StallAfter: 1}, check.Error, "--run-timeout"},
		{"leaks, then gives up", fixture.ClientVuln{UnboundSecret: true, GiveUpAfter: 2}, check.Fail, "in 1 of 2 attempts"},
		{"stops before the token request", fixture.ClientVuln{UnboundSecret: true, StopAfterAuthorize: 1}, check.Error, "stopped before"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			res := expect(t, mb33, registeredTarget(t, tt.vuln), tt.want)
			if !strings.Contains(res.Detail, tt.detail) {
				t.Fatalf("detail %q, want %q in it", res.Detail, tt.detail)
			}
		})
	}
}

func TestMB33Skips(t *testing.T) {
	expect(t, mb33, clientTarget(t, fixture.ClientVuln{}, false), check.Skip)
	expect(t, mb33, clientTarget(t, fixture.ClientVuln{}, true), check.Skip)
}
