package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb22 = check.Case{
	ID:    "MB-22",
	Role:  check.RoleAS,
	Title: "Metadata document offering only shared-secret client authentication",
	Spec:  "CIMD §4.1, §5",
	Level: check.MUST,
	Run:   runMB22,
}

// CIMD §4.1: a document MUST NOT offer client_secret_basic,
// client_secret_post or any other shared-secret method, so no AS can use
// them for a CIMD client. §5: when the AS supports none of the declared
// methods it MUST abort the authorization request with invalid_client, and
// §6.1 forbids redirecting to the client. A redirect there fails the case.
func runMB22(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	authz, stop := cimdSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	control, stop := cimdControl(ctx, t, &r, authz, "/mb-22/control")
	if stop != nil {
		return *stop
	}

	id := t.PublicURL + "/mb-22/client.json"
	redirect := t.PublicURL + "/mb-22/callback"
	doc := cimdDoc(id, redirect)
	delete(doc, "token_endpoint_auth_method")
	doc["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic", "client_secret_post"}
	cimdServe(t, "/mb-22/client.json", doc)

	res, err := cimdAuthorize(ctx, t, authz, id, redirect)
	if err != nil {
		return r.Error("authorization request: %v", err)
	}
	r.Add("client_id=%s offers only client_secret_basic and client_secret_post: %s", id, res.Summary())
	if !cimdFetched(ctx, t, "/mb-22/client.json") {
		return r.Error("the AS never fetched %s, so nothing can be concluded", id)
	}
	refused, decided := cimdRefusal(control, res, redirect)
	switch {
	case !decided:
		return r.Error("the AS ended on a page for the valid document and on another page for this one (%s); mustbreak cannot tell a refusal from the login", res.Summary())
	case !refused:
		return r.Fail("the AS redirected to the client of a document that offers only shared-secret methods")
	}
	return r.Pass("the AS fetched the document and refused the client")
}
