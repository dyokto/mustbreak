package cases

import (
	"strings"
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
)

// cimdTarget runs the fixture AS with CIMD and mustbreak's listener over
// TLS. The listener is reachable as https://localhost:port, which the AS
// treats as a public name, and as https://127.0.0.1:port, which it must
// not fetch.
func cimdTarget(t *testing.T, v fixture.ASVuln) *check.Target {
	t.Helper()
	a := fixture.NewAS(v)
	t.Cleanup(a.Close)
	a.EnableCIMD("localhost")
	tg := newTarget(t, asProfile(a))
	l := withListener(t, tg, true)
	tg.PublicURL = strings.Replace(l.URL(), "127.0.0.1", "localhost", 1)
	return tg
}

func TestCIMDNotSupportedSkips(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	for _, c := range []check.Case{mb05, mb06, mb07, mb08, mb21, mb22, mb23} {
		tg := newTarget(t, asProfile(a))
		withListener(t, tg, true)
		expect(t, c, tg, check.Skip)
	}
}
