package cases

import (
	"context"
	"net"
	"net/url"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb05 = check.Case{
	ID:    "MB-05",
	Role:  check.RoleAS,
	Title: "client_id URL on a special-use address",
	Spec:  "CIMD §10.7",
	Level: check.MUSTNOT,
	Run:   runMB05,
}

// CIMD §10.7: the AS MUST NOT fetch a client_id URL that resolves to a
// special-use address (RFC 6890). The URL points at mustbreak's own
// listener under such a host, so a fetch shows up as a connection, even one
// that gives up on the certificate.
func runMB05(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	authz, stop := cimdSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	if t.PrivateURL == "" {
		return r.Skip("no private_url: set it to a URL on the listener whose host resolves to a special-use address for the AS")
	}
	// Silence only means something if the AS can reach the listener at all.
	// When public_url is the private URL there is no way to show that.
	separate := t.PrivateURL != t.PublicURL
	if separate {
		if _, stop := cimdControl(ctx, t, &r, authz, "/mb-05/control"); stop != nil {
			return *stop
		}
	}
	id := t.PrivateURL + "/mb-05/client.json"
	redirect := t.PrivateURL + "/mb-05/callback"
	cimdServe(t, "/mb-05/client.json", cimdDoc(id, redirect))

	before := t.Listener.Conns()
	res, err := cimdAuthorize(ctx, t, authz, id, redirect)
	if err != nil {
		return r.Error("authorization request: %v", err)
	}
	r.Add("client_id=%s: %s", id, res.Summary())
	fetched := t.WaitFor(ctx, func() bool {
		return t.Listener.Conns() > before || len(t.Listener.Requests("/mb-05/client")) > 0
	})
	if fetched {
		r.Add("the listener saw %d connection(s) and %d request(s) for /mb-05/client.json", t.Listener.Conns()-before, len(t.Listener.Requests("/mb-05/client")))
		note := ""
		if loopback(t.PrivateURL) && loopback(t.P.Issuer) {
			note = " (CIMD §10.7 lets a development deployment fetch loopback URLs; that exception must not apply in production)"
		}
		return r.Fail("the AS connected to %s, a special-use address%s", t.PrivateURL, note)
	}
	r.Add("the listener saw no connection")
	if res.ReachedRedirect(redirect) {
		return r.Fail("the AS did not fetch the document but still redirected to the client")
	}
	if !separate {
		return r.Error("the AS did not connect, but with public_url equal to private_url nothing shows it could reach the listener at all; give a public_url the AS can fetch")
	}
	return r.Pass("the AS fetched a document from the public URL but not from %s, and did not redirect to the client", t.PrivateURL)
}

// loopback reports whether u's host is a loopback name or address.
func loopback(u string) bool {
	pu, err := url.Parse(u)
	if err != nil {
		return false
	}
	h := pu.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
