package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func TestMB07(t *testing.T) {
	expect(t, mb07, cimdTarget(t, fixture.ASVuln{}), check.Pass)
	expect(t, mb07, cimdTarget(t, fixture.ASVuln{SkipClientIDCheck: true}), check.Fail)
}
