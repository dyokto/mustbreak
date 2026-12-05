package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func TestMB21(t *testing.T) {
	expect(t, mb21, cimdTarget(t, fixture.ASVuln{}), check.Pass)
	expect(t, mb21, cimdTarget(t, fixture.ASVuln{AcceptNon200: true}), check.Fail)
}
