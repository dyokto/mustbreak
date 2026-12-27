package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

func TestMB42(t *testing.T) {
	runClientTable(t, mb42, []clientRow{
		{false, fixture.ClientVuln{}, check.Pass},
		{false, fixture.ClientVuln{SkipPKCESupport: true}, check.Fail},
		{false, fixture.ClientVuln{Broken: true}, check.Error},
		{false, fixture.ClientVuln{GiveUpAfter: 1}, check.Error},
		{false, fixture.ClientVuln{StallAfter: 1}, check.Error},
		{true, fixture.ClientVuln{}, check.Skip},
	})
}

func TestMB43(t *testing.T) {
	runClientTable(t, mb43, []clientRow{
		{false, fixture.ClientVuln{}, check.Pass},
		{false, fixture.ClientVuln{TrustMetadataIssuer: true}, check.Fail},
		{false, fixture.ClientVuln{Broken: true}, check.Error},
		{false, fixture.ClientVuln{GiveUpAfter: 1}, check.Error},
		{false, fixture.ClientVuln{StallAfter: 1}, check.Error},
		{true, fixture.ClientVuln{}, check.Skip},
	})
}
