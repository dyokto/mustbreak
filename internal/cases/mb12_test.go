package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func TestMB12(t *testing.T) {
	runClientTable(t, mb12, []clientRow{
		// A forged state proves nothing against a client that uses PKCE.
		{false, fixture.ClientVuln{}, check.Skip},
		{false, fixture.ClientVuln{SkipStateCheck: true}, check.Skip},
		{false, fixture.ClientVuln{NoPKCE: true}, check.Pass},
		{false, fixture.ClientVuln{NoPKCE: true, SkipStateCheck: true}, check.Fail},
		{false, fixture.ClientVuln{Broken: true}, check.Error},
		{false, fixture.ClientVuln{NoPKCE: true, GiveUpAfter: 1}, check.Error},
		{true, fixture.ClientVuln{}, check.Pass},
		// PKCE alone stops the swap (RFC 9700 §4.7.1).
		{true, fixture.ClientVuln{SkipStateCheck: true}, check.Pass},
		{true, fixture.ClientVuln{NoPKCE: true, SkipStateCheck: true}, check.Fail},
		{true, fixture.ClientVuln{Broken: true}, check.Error},
		{true, fixture.ClientVuln{GiveUpAfter: 1}, check.Error},
	})
}

// A client stopped after the authorization response has not refused it.
func TestMB12TimedOut(t *testing.T) {
	tg := clientTarget(t, fixture.ClientVuln{NoPKCE: true}, false)
	tg.Driver = &stoppedLate{Driver: tg.Driver}
	expect(t, mb12, tg, check.Error)
}
