package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func TestMB23(t *testing.T) {
	expect(t, mb23, cimdTarget(t, fixture.ASVuln{}), check.Pass)
	expect(t, mb23, cimdTarget(t, fixture.ASVuln{IgnoreGrantTypes: true}), check.Fail)
}
