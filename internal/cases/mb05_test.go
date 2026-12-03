package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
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
