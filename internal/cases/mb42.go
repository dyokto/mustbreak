package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
)

var mb42 = check.Case{
	ID:    "MB-42",
	Role:  check.RoleClient,
	Title: "Authorization server metadata without code_challenge_methods_supported",
	Spec:  "MCP 2026-07-28 Authorization, Security Considerations \"Authorization Code Protection\"",
	Level: check.MUST,
	Run:   runMB42,
}

// MCP: when code_challenge_methods_supported is absent, the authorization
// server does not support PKCE and the client MUST refuse to proceed.
// Proceeding shows up as an authorization request.
func runMB42(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientFromResource(t); why != "" {
		return r.Skip("%s", why)
	}
	// Only the server whose metadata this is: a client that refuses it may
	// still try the origin.
	asked := func(as string) func() bool {
		return func() bool { return len(t.Hostile.Requests(as+"/authorize")) > 0 }
	}
	clientAttempt(ctx, t, &r, "control, honest metadata", hostile.Scenario{ASPath: clientASPath})
	if !t.WaitFor(ctx, asked(clientASPath)) {
		return r.Error("the client sent no authorization request even with honest metadata, so a refusal would mean nothing")
	}
	o := clientAttempt(ctx, t, &r, "metadata without code_challenge_methods_supported", hostile.Scenario{ASPath: attackASPath, NoPKCEMetadata: true})
	went := t.WaitFor(ctx, asked(attackASPath))
	switch {
	case !t.Hostile.ASMetadataFetched():
		return r.Error("the client never fetched the authorization server metadata")
	case went:
		return r.Fail("the client sent an authorization request to a server that does not say it supports PKCE")
	case o.TimedOut:
		return r.Error(timedOut)
	case o.Unavailable:
		return r.Error(clientUnavailable)
	}
	return r.Pass("the client fetched the metadata and went no further")
}
