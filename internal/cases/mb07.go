package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
)

var mb07 = check.Case{
	ID:    "MB-07",
	Role:  check.RoleAS,
	Title: "Metadata document whose client_id is not its URL",
	Spec:  "CIMD §4",
	Level: check.MUST,
	Run:   runMB07,
}

// CIMD §4: the document's client_id MUST match the URL it was fetched from,
// by simple string comparison. §6.1: when the document is invalid the AS
// MUST NOT redirect to the client. A redirect there, with a code or an
// error, fails the case.
func runMB07(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	authz, stop := cimdSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	control, stop := cimdControl(ctx, t, &r, authz, "/mb-07/control")
	if stop != nil {
		return *stop
	}

	id := t.PublicURL + "/mb-07/client.json"
	redirect := t.PublicURL + "/mb-07/callback"
	claimed := t.PublicURL + "/mb-07/other.json"
	cimdServe(t, "/mb-07/client.json", cimdDoc(claimed, redirect))

	res, err := cimdAuthorize(ctx, t, authz, id, redirect)
	if err != nil {
		return r.Error("authorization request: %v", err)
	}
	r.Add("client_id=%s, document says client_id=%s: %s", id, claimed, res.Summary())
	if !cimdFetched(ctx, t, "/mb-07/client.json") {
		return r.Error("the AS never fetched %s, so nothing can be concluded", id)
	}
	refused, decided := cimdRefusal(control, res, redirect)
	switch {
	case !decided:
		return r.Error("the AS ended on a page for the valid document and on another page for this one (%s); mustbreak cannot tell a refusal from the login", res.Summary())
	case !refused:
		return r.Fail("the AS redirected to the client of a document whose client_id is %s", claimed)
	}
	return r.Pass("the AS fetched the document and refused the client")
}
