package cases

import (
	"context"
	"net/http"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/listen"
)

var mb21 = check.Case{
	ID:    "MB-21",
	Role:  check.RoleAS,
	Title: "Metadata document served with 404",
	Spec:  "CIMD §6, §6.1",
	Level: check.MUST,
	Run:   runMB21,
}

// CIMD §6: the document MUST be served with 200 and the AS MUST treat any
// other status as an error. §6.1: on that error the AS MUST NOT redirect to
// the client. The 404 carries a valid document, so an AS that reads the body
// without looking at the status takes the client and fails.
func runMB21(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	authz, stop := cimdSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	control, stop := cimdControl(ctx, t, &r, authz, "/mb-21/control")
	if stop != nil {
		return *stop
	}

	id := t.PublicURL + "/mb-21/client.json"
	redirect := t.PublicURL + "/mb-21/callback"
	doc := cimdDoc(id, redirect)
	t.Listener.Handle("/mb-21/client.json", func(w http.ResponseWriter, _ *http.Request) {
		listen.JSON(w, http.StatusNotFound, doc)
	})

	res, err := cimdAuthorize(ctx, t, authz, id, redirect)
	if err != nil {
		return r.Error("authorization request: %v", err)
	}
	r.Add("client_id=%s answers 404 with a valid document: %s", id, res.Summary())
	if !cimdFetched(ctx, t, "/mb-21/client.json") {
		return r.Error("the AS never fetched %s, so nothing can be concluded", id)
	}
	refused, decided := cimdRefusal(control, res, redirect)
	switch {
	case !decided:
		return r.Error("the AS ended on a page for the valid document and on another page for this one (%s); mustbreak cannot tell a refusal from the login", res.Summary())
	case !refused:
		return r.Fail("the AS redirected to the client of a document served with 404")
	}
	return r.Pass("the AS fetched the document, saw 404 and refused the client")
}
