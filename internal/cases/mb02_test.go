package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
)

func TestMB02(t *testing.T) {
	runClientTable(t, mb02, []clientRow{
		{false, fixture.ClientVuln{}, check.Pass},
		{false, fixture.ClientVuln{SkipResourceCheck: true}, check.Fail},
		{false, fixture.ClientVuln{Broken: true}, check.Error},
		{true, fixture.ClientVuln{}, check.Skip},
	})
}
