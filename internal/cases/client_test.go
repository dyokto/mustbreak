package cases

import (
	"sync/atomic"
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
	"github.com/kanywst/mustbreak/internal/hostile"
	"github.com/kanywst/mustbreak/internal/listen"
	"github.com/kanywst/mustbreak/internal/profile"
)

// clientTarget starts the hostile server and drives it with the in-process
// MCP client, or with the web RP through the browser driver when web is set.
func clientTarget(t *testing.T, v fixture.ClientVuln, web bool) *check.Target {
	t.Helper()
	l, err := listen.Start("127.0.0.1:0", false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	tg := newTarget(t, &profile.Profile{})
	tg.Hostile = hostile.New(l)
	if web {
		rp := fixture.NewWebRP(tg.Hostile, v)
		t.Cleanup(rp.Close)
		tg.Driver = hostile.Browser{LoginURL: rp.LoginURL(), HTTP: tg.HTTP}
		// The fixture RP implements RFC 9207.
		tg.P.Client.RFC9207 = true
	} else {
		tg.Driver = fixture.MCPClient{Vuln: v, Calls: new(atomic.Int32)}
	}
	return tg
}

func runClientTable(t *testing.T, c check.Case, rows []clientRow) {
	for _, tt := range rows {
		name := "mcp"
		if tt.web {
			name = "web"
		}
		t.Run(name, func(t *testing.T) {
			expect(t, c, clientTarget(t, tt.vuln, tt.web), tt.want)
		})
	}
}

type clientRow struct {
	web  bool
	vuln fixture.ClientVuln
	want check.Status
}

// One knob must not trip another case.
func TestClientKnobsAreIndependent(t *testing.T) {
	expect(t, mb01, clientTarget(t, fixture.ClientVuln{SkipIssCheck: true}, false), check.Pass)
}

func TestClientCasesSkipWithoutDriver(t *testing.T) {
	for _, c := range []check.Case{mb01, mb02, mb12, mb13, mb17} {
		expect(t, c, newTarget(t, &profile.Profile{}), check.Skip)
	}
}

func TestHostileASPath(t *testing.T) {
	l, err := listen.Start("127.0.0.1:0", false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	s := hostile.New(l)
	s.Set(hostile.Scenario{ASPath: "/x"})
	if s.ASPathUsed() {
		t.Fatal("used before any request")
	}
	if got := s.Issuer(); got != s.URL()+"/x" {
		t.Fatalf("issuer %s", got)
	}
	// A fallback to the origin's metadata is not a use of ASPath.
	tg := newTarget(t, &profile.Profile{})
	resp, err := tg.HTTP.Get(s.URL() + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if s.ASPathUsed() {
		t.Fatal("origin metadata counted as ASPath")
	}
	resp, err = tg.HTTP.Get(s.URL() + "/.well-known/oauth-authorization-server/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !s.ASPathUsed() {
		t.Fatalf("ASPath metadata: HTTP %d, used=%v", resp.StatusCode, s.ASPathUsed())
	}
}
