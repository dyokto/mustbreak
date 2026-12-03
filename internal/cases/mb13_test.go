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
		// Each variant on its own.
		{false, fixture.ClientVuln{IssAnyValue: true}, check.Fail},
		{false, fixture.ClientVuln{IssTrailingSlash: true}, check.Fail},
		{false, fixture.ClientVuln{IssAllowMissing: true}, check.Fail},
		{false, fixture.ClientVuln{Broken: true}, check.Error},
		{false, fixture.ClientVuln{GiveUpAfter: 1}, check.Error},
		{true, fixture.ClientVuln{}, check.Pass},
		{true, fixture.ClientVuln{SkipIssCheck: true}, check.Fail},
	})
}

// A client that skips only the sub check still passes MB-13.
func TestMB13OnlyIss(t *testing.T) {
	expect(t, mb13, clientTarget(t, fixture.ClientVuln{SkipSubCheck: true}, false), check.Pass)
}

// A web client that does not claim RFC 9207 is not bound by it.
func TestMB13WebWithoutRFC9207(t *testing.T) {
	tg := clientTarget(t, fixture.ClientVuln{SkipIssCheck: true}, true)
	tg.P.Client.RFC9207 = false
	expect(t, mb13, tg, check.Skip)
}
