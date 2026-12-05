package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb23 = check.Case{
	ID:    "MB-23",
	Role:  check.RoleAS,
	Title: "Metadata document whose grant_types the AS does not support",
	Spec:  "CIMD §6",
	Level: check.MUST,
	Run:   runMB23,
}

// CIMD §6: the AS MUST intersect the document's grant_types with its own
// and MUST reject the request with invalid_client when nothing is left.
// §6.1 forbids redirecting to the client on an invalid document. A redirect
// there, with a code or an error, fails the case.
func runMB23(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	authz, stop := cimdSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	control, stop := cimdControl(ctx, t, &r, authz, "/mb-23/control")
	if stop != nil {
		return *stop
	}

	id := t.PublicURL + "/mb-23/client.json"
	redirect := t.PublicURL + "/mb-23/callback"
	doc := cimdDoc(id, redirect)
	doc["grant_types"] = []string{"urn:mustbreak:unsupported"}
	cimdServe(t, "/mb-23/client.json", doc)

	res, err := cimdAuthorize(ctx, t, authz, id, redirect)
	if err != nil {
		return r.Error("authorization request: %v", err)
	}
	r.Add("client_id=%s declares grant_types=[urn:mustbreak:unsupported]: %s", id, res.Summary())
	if !cimdFetched(ctx, t, "/mb-23/client.json") {
		return r.Error("the AS never fetched %s, so nothing can be concluded", id)
	}
	refused, decided := cimdRefusal(control, res, redirect)
	switch {
	case !decided:
		return r.Error("the AS ended on a page for the valid document and on another page for this one (%s); mustbreak cannot tell a refusal from the login", res.Summary())
	case !refused:
		return r.Fail("the AS redirected to the client of a document with no grant type in common with it")
	}
	return r.Pass("the AS fetched the document and refused the client")
}
