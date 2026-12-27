package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func TestMB01(t *testing.T) {
	runClientTable(t, mb01, []clientRow{
		{false, fixture.ClientVuln{}, check.Pass},
		{false, fixture.ClientVuln{SkipResourceCheck: true}, check.Fail},
		{false, fixture.ClientVuln{Broken: true}, check.Error},
		{false, fixture.ClientVuln{StallAfter: 1}, check.Error},
		{true, fixture.ClientVuln{}, check.Skip},
	})
}
