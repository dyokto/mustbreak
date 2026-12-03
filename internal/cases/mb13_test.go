package cases

import (
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
)

func TestMB13(t *testing.T) {
	runClientTable(t, mb13, []clientRow{
		{false, fixture.ClientVuln{}, check.Pass},
		{false, fixture.ClientVuln{SkipIssCheck: true}, check.Fail},
		{false, fixture.ClientVuln{Broken: true}, check.Error},
		{true, fixture.ClientVuln{}, check.Pass},
		{true, fixture.ClientVuln{SkipIssCheck: true}, check.Fail},
	})
}

// A client that skips only the sub check still passes MB-13.
func TestMB13OnlyIss(t *testing.T) {
	expect(t, mb13, clientTarget(t, fixture.ClientVuln{SkipSubCheck: true}, false), check.Pass)
}
