package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
)

func TestMB06(t *testing.T) {
	expect(t, mb06, cimdTarget(t, fixture.ASVuln{}), check.Pass)
	// The fixture checks only the first URL for a special-use address, as
	// an AS that follows redirects typically does.
	expect(t, mb06, cimdTarget(t, fixture.ASVuln{FollowRedirects: true}), check.Fail)
}

func TestMB06NoFetchIsError(t *testing.T) {
	// No public name: the compliant AS will not fetch anything from the
	// listener, so the control cannot prove fetching works.
	tg := cimdTarget(t, fixture.ASVuln{})
	tg.PublicURL = tg.PrivateURL
	expect(t, mb06, tg, check.Error)
}
