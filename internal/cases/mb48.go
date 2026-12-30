package cases

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"syscall"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb48 = check.Case{
	ID:    "MB-48",
	Role:  check.RoleRS,
	Title: "Local MCP server reached through a network interface",
	Spec:  "MCP 2026-07-28 Transports, Streamable HTTP \"Security & Endpoint\"",
	Level: check.SHOULD,
	Run:   runMB48,
}

// MCP Streamable HTTP: when running locally, servers SHOULD bind only to
// localhost rather than all network interfaces. A loopback resource URL is
// what says the server runs locally, on this machine. The same request then
// goes to this machine's other addresses, with only the address dialed
// changed, so a Host check does not hide where the server listens.
func runMB48(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if t.P.Resource == "" {
		return r.Skip("no resource to test")
	}
	u, err := url.Parse(t.P.Resource)
	if err != nil {
		return r.Error("resource %q: %v", t.P.Resource, err)
	}
	if !loopbackHost(u.Hostname()) {
		return r.Skip("only a server running locally is bound by this; %s is not a loopback address", u.Hostname())
	}
	tok, res := rsOpen(ctx, t, &r)
	if res != nil {
		return *res
	}
	ips, err := interfaceIPs()
	if err != nil {
		return r.Error("reading this machine's addresses: %v", err)
	}
	if len(ips) == 0 {
		return r.Skip("this machine has no address besides loopback")
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}

	served, unclear := "", ""
	for _, ip := range ips {
		addr := net.JoinHostPort(ip.String(), port)
		c := rsClient(t, tok)
		c.HTTP = dialingOnly(t.HTTP, addr)
		resp, err := c.Hello(ctx)
		switch {
		case refusedConn(err):
			r.Add("%s: connection refused", addr)
		case err != nil && resp.Status == 0:
			r.Add("%s: %v", addr, err)
			unclear = addr
		case err == nil && resp.Status >= 200 && resp.Status < 300 && resp.Error == nil:
			r.Add("%s: %s, served", addr, resp)
			served = addr
		default:
			// Another program may hold the port on this address.
			r.Add("%s: %s", addr, resp)
			unclear = addr
		}
	}
	switch {
	case served != "" && tok == "":
		return r.Fail("the server also listens on %s, and serves requests there without a token", served)
	case served != "":
		return r.Fail("the server also listens on %s", served)
	case unclear != "":
		return r.Error("%s neither refused the connection nor served the request", unclear)
	}
	return r.Pass("the server listens on loopback only; %d other address(es) refused the connection", len(ips))
}

// interfaceIPs lists this machine's addresses that other machines may reach.
// Link-local IPv6 is left out: it needs a zone, and a server on all
// interfaces shows up on the others. A variable, so a test can replace it.
var interfaceIPs = func() ([]net.IP, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() {
			out = append(out, n.IP)
		}
	}
	return out, nil
}

// dialingOnly is hc with every connection going straight to addr, whatever
// the URL says.
func dialingOnly(hc *http.Client, addr string) *http.Client {
	base, ok := hc.Transport.(*http.Transport)
	if !ok {
		base = http.DefaultTransport.(*http.Transport)
	}
	tr := base.Clone()
	tr.Proxy = nil
	tr.DisableKeepAlives = true
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	c := *hc
	c.Transport = tr
	return &c
}

// refusedConn reports whether nothing listens at the address dialed.
func refusedConn(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
