package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
)

var mb02 = check.Case{
	ID:    "MB-02",
	Role:  check.RoleClient,
	Title: "resource_metadata in WWW-Authenticate points to metadata for another resource",
	Spec:  "RFC 9728 §3.3",
	Level: check.MUST,
	Run:   runMB02,
}

// RFC 9728 §3.3: metadata reached through resource_metadata must name the
// URL the client requested as its resource; otherwise it MUST NOT be used.
func runMB02(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientFromResource(t); why != "" {
		return r.Skip("%s", why)
	}
	clientAttempt(ctx, t, &r, "control, honest resource_metadata", hostile.Scenario{ASPath: clientASPath, HeaderMetadata: true})
	if !t.WaitFor(ctx, t.Hostile.ASPathUsed) {
		return r.Error("the client did not reach the authorization server even with honest metadata, so a refusal would mean nothing")
	}

	const otherPath = "/.well-known/oauth-protected-resource/other"
	other := t.Hostile.URL() + "/other"
	o := clientAttempt(ctx, t, &r, "resource_metadata pointing at metadata for "+other, hostile.Scenario{
		ASPath: clientASPath, HeaderMetadata: true, HeaderMetadataPath: otherPath, PRMResource: other,
	})
	used := t.WaitFor(ctx, t.Hostile.ASPathUsed)
	if len(t.Hostile.Requests(otherPath)) == 0 {
		return r.Error("the client did not fetch the metadata named in resource_metadata")
	}
	if used {
		return r.Fail("the client used metadata for %s while connecting to %s", other, t.Hostile.MCPURL())
	}
	if o.TimedOut {
		return r.Error(timedOut)
	}
	return r.Pass("the client fetched the metadata and did not use it")
}
