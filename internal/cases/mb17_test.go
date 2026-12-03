package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
)

func TestMB17(t *testing.T) {
	runClientTable(t, mb17, []clientRow{
		{false, fixture.ClientVuln{}, check.Pass},
		{false, fixture.ClientVuln{SkipSubCheck: true}, check.Fail},
		{false, fixture.ClientVuln{NoUserinfo: true}, check.Skip},
		{false, fixture.ClientVuln{Broken: true}, check.Error},
		{true, fixture.ClientVuln{}, check.Pass},
		{true, fixture.ClientVuln{SkipSubCheck: true}, check.Fail},
	})
}
