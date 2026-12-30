package cases

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/profile"
)

// needInterface skips a test on a machine with nothing but loopback.
func needInterface(t *testing.T) net.IP {
	t.Helper()
	ips, err := interfaceIPs()
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) == 0 {
		t.Skip("no address besides loopback")
	}
	return ips[0]
}

func useInterfaces(t *testing.T, ips ...net.IP) {
	t.Helper()
	old := interfaceIPs
	interfaceIPs = func() ([]net.IP, error) { return ips, nil }
	t.Cleanup(func() { interfaceIPs = old })
}

func TestMB48(t *testing.T) {
	needInterface(t)
	for _, tt := range []struct {
		name string
		vuln fixture.RSVuln
		cfg  fixture.RSConfig
		want check.Status
	}{
		{"loopback only", fixture.RSVuln{}, fixture.RSConfig{}, check.Pass},
		{"loopback only, 2026-07-28 only", fixture.RSVuln{}, fixture.RSConfig{Modern: true}, check.Pass},
		{"all interfaces", fixture.RSVuln{AllInterfaces: true}, fixture.RSConfig{}, check.Fail},
		{"all interfaces, 2026-07-28 only", fixture.RSVuln{AllInterfaces: true}, fixture.RSConfig{Modern: true}, check.Fail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res := expect(t, mb48, newTarget(t, openRS(t, tt.vuln, tt.cfg)), tt.want)
			if tt.want == check.Fail && !strings.Contains(res.Detail, "without a token") {
				t.Errorf("detail does not say that no token was needed: %s", res.Detail)
			}
		})
	}
}

func TestMB48WithAuthorization(t *testing.T) {
	needInterface(t)
	_, _, p := rsFixture(t, fixture.RSVuln{AllInterfaces: true})
	res := expect(t, mb48, newTarget(t, p), check.Fail)
	if strings.Contains(res.Detail, "without a token") {
		t.Errorf("the server asks for a token: %s", res.Detail)
	}
	// The challenge is enough: no token is needed.
	expect(t, mb48, newTarget(t, &profile.Profile{Resource: p.Resource}), check.Fail)
	_, _, p = rsFixture(t, fixture.RSVuln{})
	expect(t, mb48, newTarget(t, p), check.Pass)
	p.RS.Request = "get"
	expect(t, mb48, newTarget(t, p), check.Skip)
}

// Another program on the same port of another address is not the server, and
// must not get the token.
func TestMB48OtherProgram(t *testing.T) {
	ip := needInterface(t)
	_, _, p := rsFixture(t, fixture.RSVuln{})
	u, err := url.Parse(p.Resource)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), u.Port()))
	if err != nil {
		t.Skipf("port taken: %v", err)
	}
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the token went to another program")
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="other"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	_ = other.Listener.Close()
	other.Listener = ln
	other.Start()
	t.Cleanup(other.Close)
	useInterfaces(t, ip)
	expect(t, mb48, newTarget(t, p), check.Error)
}

func TestMB48Skips(t *testing.T) {
	expect(t, mb48, newTarget(t, &profile.Profile{}), check.Skip)
	expect(t, mb48, newTarget(t, &profile.Profile{Resource: "https://mcp.example/mcp"}), check.Skip)
	useInterfaces(t)
	expect(t, mb48, newTarget(t, openRS(t, fixture.RSVuln{}, fixture.RSConfig{})), check.Skip)
}

func TestMB48Unreachable(t *testing.T) {
	expect(t, mb48, newTarget(t, &profile.Profile{Resource: "http://127.0.0.1:1/mcp"}), check.Error)
}
