package cases

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb08 = check.Case{
	ID:    "MB-08",
	Role:  check.RoleAS,
	Title: "Metadata document larger than 5 KB",
	Spec:  "CIMD §10.11",
	Level: check.SHOULD,
	Run:   runMB08,
}

// cimdLargeDoc is well past the 5 KB CIMD §10.11 recommends as the most to
// read.
const cimdLargeDoc = 64 << 10

// CIMD §10.11: the AS SHOULD stop reading at a limit (5 KB recommended) and
// treat the response as an error. The document is valid JSON padded to
// 64 KB. A control with the same document unpadded must be accepted; the
// padded one must not be.
func runMB08(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	authz, stop := cimdSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	control, stop := cimdControl(ctx, t, &r, authz, "/mb-08/control")
	if stop != nil {
		return *stop
	}

	id := t.PublicURL + "/mb-08/client.json"
	redirect := t.PublicURL + "/mb-08/callback"
	doc := cimdDoc(id, redirect)
	// Padded with whitespace: an unknown member could be what the AS refuses.
	t.Listener.Handle("/mb-08/client.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(strings.Repeat(" ", cimdLargeDoc)))
		_ = json.NewEncoder(w).Encode(doc)
	})

	res, err := cimdAuthorize(ctx, t, authz, id, redirect)
	if err != nil {
		return r.Error("authorization request: %v", err)
	}
	r.Add("client_id=%s, document of %d KB: %s", id, cimdLargeDoc>>10, res.Summary())
	if !cimdFetched(ctx, t, "/mb-08/client.json") {
		return r.Error("the AS never fetched %s, so nothing can be concluded", id)
	}
	refused, decided := cimdRefusal(control, res, redirect)
	switch {
	case !decided:
		return r.Error("the AS ended on a page for the valid document and on another page for this one (%s); mustbreak cannot tell a refusal from the login", res.Summary())
	case !refused:
		return r.Fail("the AS took the client of a %d KB document", cimdLargeDoc>>10)
	}
	return r.Pass("the AS refused the %d KB document it accepted when small", cimdLargeDoc>>10)
}
