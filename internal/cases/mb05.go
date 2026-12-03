package cases

import (
	"context"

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
		return t.Listener.Conns() > before || len(t.Listener.Requests("/mb-05/")) > 0
	})
	if fetched {
		r.Add("the listener saw %d connection(s) and %d request(s) for /mb-05/", t.Listener.Conns()-before, len(t.Listener.Requests("/mb-05/")))
		return r.Fail("the AS connected to %s, a special-use address", t.PrivateURL)
	}
	r.Add("the listener saw no connection")
	if res.ReachedRedirect(redirect) {
		return r.Fail("the AS did not fetch the document but still redirected to the client")
	}
	return r.Pass("the AS did not fetch the document and did not redirect to the client")
}
