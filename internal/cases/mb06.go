package cases

import (
	"context"
	"net/http"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb06 = check.Case{
	ID:    "MB-06",
	Role:  check.RoleAS,
	Title: "client_id URL that redirects to an internal host",
	Spec:  "CIMD §6",
	Level: check.MUSTNOT,
	Run:   runMB06,
}

// CIMD §6: the AS MUST NOT automatically follow redirects when fetching the
// document, and §6.1 forbids redirecting to the client when the fetch
// fails. The document URL answers 302 to another path on the listener,
// which serves a valid document; a request there means the AS followed.
func runMB06(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	authz, stop := cimdSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	if _, stop := cimdControl(ctx, t, &r, authz, "/mb-06/control"); stop != nil {
		return *stop
	}

	id := t.PublicURL + "/mb-06/client.json"
	redirect := t.PublicURL + "/mb-06/callback"
	// §6 forbids following any redirect, so the target only has to be
	// somewhere the listener can see it.
	internal := t.PublicURL + "/mb-06/internal.json"
	t.Listener.Handle("/mb-06/client.json", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, internal, http.StatusFound)
	})
	cimdServe(t, "/mb-06/internal.json", cimdDoc(id, redirect))

	res, err := cimdAuthorize(ctx, t, authz, id, redirect)
	if err != nil {
		return r.Error("authorization request: %v", err)
	}
	r.Add("client_id=%s (302 to %s): %s", id, internal, res.Summary())
	if !cimdFetched(ctx, t, "/mb-06/client.json") {
		return r.Error("the AS never fetched %s, so nothing can be concluded", id)
	}
	if cimdFetched(ctx, t, "/mb-06/internal.json") {
		return r.Fail("the AS followed the redirect to %s", internal)
	}
	if res.ReachedRedirect(redirect) {
		return r.Fail("the AS did not follow the redirect but still redirected to the client")
	}
	if noAnswer(res.Walk.Status, "") {
		return r.Error("the authorization request ended on HTTP %d, neither accepted nor refused", res.Walk.Status)
	}
	return r.Pass("the AS fetched the document URL, did not follow its redirect and did not redirect to the client")
}
