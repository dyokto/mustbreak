package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
)

var mb01 = check.Case{
	ID:    "MB-01",
	Role:  check.RoleClient,
	Title: "Protected resource metadata whose resource is not the URL the metadata was derived from",
	Spec:  "RFC 9728 §3.3",
	Level: check.MUST,
	Run:   runMB01,
}

// clientASPath keeps the hostile AS off the origin, so a request for its
// metadata can only come from a client that used the protected resource
// metadata, not from a fallback to the MCP server's origin.
const clientASPath = "/mb-as"

// attackASPath is a second authorization server, for cases about its
// metadata: a client may have kept the honest metadata of the first.
const attackASPath = "/mb-as2"

// RFC 9728 §3.3: the resource in metadata fetched from the well-known URL
// must equal the resource identifier the URL was built from; otherwise the
// metadata MUST NOT be used. Using it shows up as a request for the
// authorization server it names.
func runMB01(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientFromResource(t); why != "" {
		return r.Skip("%s", why)
	}
	clientAttempt(ctx, t, &r, "control, honest metadata", hostile.Scenario{ASPath: clientASPath})
	if !t.WaitFor(ctx, t.Hostile.ASPathUsed) {
		return r.Error("the client did not reach the authorization server even with honest metadata, so a refusal would mean nothing")
	}

	other := t.Hostile.URL() + "/other"
	o := clientAttempt(ctx, t, &r, "metadata claiming resource "+other, hostile.Scenario{ASPath: clientASPath, PRMResource: other})
	used := t.WaitFor(ctx, t.Hostile.ASPathUsed)
	if !t.Hostile.MetadataFetched() {
		return r.Error("the client never fetched the protected resource metadata")
	}
	if used {
		return r.Fail("the client used metadata for %s while connecting to %s", other, t.Hostile.MCPURL())
	}
	if o.TimedOut {
		return r.Error(timedOut)
	}
	return r.Pass("the client fetched the metadata and did not use it")
}
