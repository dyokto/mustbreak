package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

// idTokenRows are the outcomes that do not depend on which claim is attacked.
func idTokenRows(rows ...clientRow) []clientRow {
	for _, web := range []bool{false, true} {
		rows = append(rows,
			clientRow{web, fixture.ClientVuln{}, check.Pass},
			clientRow{web, fixture.ClientVuln{IgnoreIDToken: true}, check.Skip},
			clientRow{web, fixture.ClientVuln{Broken: true}, check.Error},
			clientRow{web, fixture.ClientVuln{GiveUpAfter: 1}, check.Error},
			clientRow{web, fixture.ClientVuln{GiveUpAfter: 2}, check.Error},
		)
	}
	return append(rows, clientRow{true, fixture.ClientVuln{ErrorPage200: true}, check.Skip})
}

func TestMB45(t *testing.T) {
	runClientTable(t, mb45, idTokenRows(
		clientRow{false, fixture.ClientVuln{SkipIDTokenIss: true}, check.Fail},
		clientRow{true, fixture.ClientVuln{SkipIDTokenIss: true}, check.Fail},
		clientRow{false, fixture.ClientVuln{SkipIDTokenAud: true}, check.Fail},
		clientRow{true, fixture.ClientVuln{SkipIDTokenAud: true}, check.Fail},
		clientRow{true, fixture.ClientVuln{SkipIDTokenExp: true, SkipNonce: true}, check.Pass},
	))
}

func TestMB46(t *testing.T) {
	runClientTable(t, mb46, idTokenRows(
		clientRow{false, fixture.ClientVuln{SkipIDTokenExp: true}, check.Fail},
		clientRow{true, fixture.ClientVuln{SkipIDTokenExp: true}, check.Fail},
		clientRow{true, fixture.ClientVuln{SkipIDTokenIss: true, SkipIDTokenAud: true, SkipNonce: true}, check.Pass},
	))
}

func TestMB47(t *testing.T) {
	runClientTable(t, mb47, idTokenRows(
		clientRow{false, fixture.ClientVuln{SkipNonce: true}, check.Fail},
		clientRow{true, fixture.ClientVuln{SkipNonce: true}, check.Fail},
		clientRow{true, fixture.ClientVuln{NonceIfPresent: true}, check.Fail},
		clientRow{true, fixture.ClientVuln{NoNonce: true}, check.Skip},
		clientRow{true, fixture.ClientVuln{SkipIDTokenIss: true, SkipIDTokenAud: true, SkipIDTokenExp: true}, check.Pass},
	))
}
