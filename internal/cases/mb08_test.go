package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
)

func TestMB08(t *testing.T) {
	expect(t, mb08, cimdTarget(t, fixture.ASVuln{}), check.Pass)
	expect(t, mb08, cimdTarget(t, fixture.ASVuln{NoSizeLimit: true}), check.Fail)
}
