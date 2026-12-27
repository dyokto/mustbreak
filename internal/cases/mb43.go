package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
)

var mb43 = check.Case{
	ID:    "MB-43",
	Role:  check.RoleClient,
	Title: "Authorization server metadata that claims another issuer",
	Spec:  "RFC 8414 §3.3; MCP 2026-07-28 Authorization \"Authorization Server Metadata Discovery\"",
	Level: check.MUSTNOT,
	Run:   runMB43,
}

// RFC 8414 §3.3: metadata whose issuer is not the identifier its URL was
// built from MUST NOT be used. Using it shows up as a request to one of the
// endpoints it names. The iss check of MB-13 rests on this one.
func runMB43(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientFromResource(t); why != "" {
		return r.Skip("%s", why)
	}
	used := func(as string) string {
		for _, p := range []string{"/register", "/authorize", "/token"} {
			if len(t.Hostile.Requests(as+p)) > 0 {
				return as + p
			}
		}
		return ""
	}
	clientAttempt(ctx, t, &r, "control, honest metadata", hostile.Scenario{ASPath: clientASPath})
	if !t.WaitFor(ctx, func() bool { return used(clientASPath) != "" }) {
		return r.Error("the client used no endpoint from honest metadata either, so a refusal would mean nothing")
	}
	other := t.Hostile.URL() + otherASPath
	o := clientAttempt(ctx, t, &r, "metadata claiming issuer "+other, hostile.Scenario{ASPath: attackASPath, MetadataIssuer: other})
	t.WaitFor(ctx, func() bool { return used(attackASPath) != "" })
	switch p := used(attackASPath); {
	case !t.Hostile.ASMetadataFetched():
		return r.Error("the client never fetched the authorization server metadata")
	case p != "":
		r.Add("the client sent a request to %s", t.Hostile.URL()+p)
		return r.Fail("the client used metadata that claims issuer %s but was fetched for %s", other, t.Hostile.Issuer())
	case o.TimedOut:
		return r.Error(timedOut)
	case o.Unavailable:
		return r.Error(clientUnavailable)
	}
	return r.Pass("the client fetched the metadata and did not use it")
}
