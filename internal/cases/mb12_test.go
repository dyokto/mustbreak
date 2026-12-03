package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
)

func TestMB12(t *testing.T) {
	runClientTable(t, mb12, []clientRow{
		{false, fixture.ClientVuln{}, check.Pass},
		{false, fixture.ClientVuln{SkipStateCheck: true}, check.Fail},
		{false, fixture.ClientVuln{Broken: true}, check.Error},
		{true, fixture.ClientVuln{}, check.Pass},
		{true, fixture.ClientVuln{SkipStateCheck: true}, check.Fail},
		{true, fixture.ClientVuln{Broken: true}, check.Error},
	})
}
