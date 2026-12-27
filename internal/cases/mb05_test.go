package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func TestMB05(t *testing.T) {
	expect(t, mb05, cimdTarget(t, fixture.ASVuln{}), check.Pass)
	expect(t, mb05, cimdTarget(t, fixture.ASVuln{FetchSpecialUse: true}), check.Fail)
}

func TestMB05NoPrivateURLSkips(t *testing.T) {
	tg := cimdTarget(t, fixture.ASVuln{})
	tg.PrivateURL = ""
	expect(t, mb05, tg, check.Skip)
}

// With public_url equal to private_url there is nothing to show the AS can
// reach the listener, so silence is not a pass.
func TestMB05SameURL(t *testing.T) {
	tg := cimdTarget(t, fixture.ASVuln{})
	tg.PublicURL = tg.PrivateURL
	expect(t, mb05, tg, check.Error)

	tg = cimdTarget(t, fixture.ASVuln{FetchSpecialUse: true})
	tg.PublicURL = tg.PrivateURL
	expect(t, mb05, tg, check.Fail)
}

// An AS that cannot reach the listener at all errors in MB-05 instead of
// passing.
func TestMB05Unreachable(t *testing.T) {
	tg := cimdTarget(t, fixture.ASVuln{FetchSpecialUse: true})
	tg.PublicURL = "https://localhost:1"
	expect(t, mb05, tg, check.Error)
}

// A private_url that leads nowhere explains the silence as well as a check
// in the AS does.
func TestMB05PrivateURLUnreachable(t *testing.T) {
	tg := cimdTarget(t, fixture.ASVuln{})
	tg.PrivateURL = "https://127.0.0.1:1"
	expect(t, mb05, tg, check.Error)
}
