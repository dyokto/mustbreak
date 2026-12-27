package cases

import (
	"context"
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/hostile"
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

// stoppedLate reports every attempt after the first as stopped by the time
// limit.
type stoppedLate struct {
	hostile.Driver
	n int
}

func (d *stoppedLate) Connect(ctx context.Context, s *hostile.Server) hostile.Outcome {
	o := d.Driver.Connect(ctx, s)
	d.n++
	o.TimedOut = d.n > 1
	return o
}

// A client stopped after the authorization response has not refused it.
func TestMB13TimedOut(t *testing.T) {
	tg := clientTarget(t, fixture.ClientVuln{}, false)
	tg.Driver = &stoppedLate{Driver: tg.Driver}
	expect(t, mb13, tg, check.Error)
}
