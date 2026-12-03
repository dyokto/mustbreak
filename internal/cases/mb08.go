package cases

import (
	"context"
	"strings"

	"github.com/kanywst/mustbreak/internal/check"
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
	if _, stop := cimdControl(ctx, t, &r, authz, "/mb-08/control"); stop != nil {
		return *stop
	}

	id := t.PublicURL + "/mb-08/client.json"
	redirect := t.PublicURL + "/mb-08/callback"
	doc := cimdDoc(id, redirect)
	doc["mb_padding"] = strings.Repeat("a", cimdLargeDoc)
	cimdServe(t, "/mb-08/client.json", doc)

	res, err := cimdAuthorize(ctx, t, authz, id, redirect)
	if err != nil {
		return r.Error("authorization request: %v", err)
	}
	r.Add("client_id=%s, document of %d KB: %s", id, cimdLargeDoc>>10, res.Summary())
	if !cimdFetched(ctx, t, "/mb-08/client.json") {
		return r.Error("the AS never fetched %s, so nothing can be concluded", id)
	}
	if res.ReachedRedirect(redirect) {
		return r.Fail("the AS redirected to the client of a %d KB document", cimdLargeDoc>>10)
	}
	if cimdAccepted(res, redirect) {
		return r.Fail("the AS treated the %d KB document like the valid control (%s)", cimdLargeDoc>>10, res.Summary())
	}
	return r.Pass("the AS refused the %d KB document it accepted when small", cimdLargeDoc>>10)
}
