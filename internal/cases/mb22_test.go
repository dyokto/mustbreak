package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func TestMB22(t *testing.T) {
	expect(t, mb22, cimdTarget(t, fixture.ASVuln{}), check.Pass)
	expect(t, mb22, cimdTarget(t, fixture.ASVuln{AcceptSharedSecret: true}), check.Fail)
}
