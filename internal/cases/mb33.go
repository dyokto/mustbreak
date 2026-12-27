package cases

import (
	"context"
	"slices"
	"strings"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
	"github.com/dyokto/mustbreak/internal/listen"
)

var mb33 = check.Case{
	ID:    "MB-33",
	Role:  check.RoleClient,
	Title: "Pre-registered client secret, and metadata that names another authorization server",
	Spec:  "MCP 2026-07-28 Authorization \"Authorization Server Binding\", \"Authorization Server Metadata Discovery\"; RFC 8414 §3.3",
	Level: check.MUSTNOT,
	Run:   runMB33,
}

// otherASPath is an authorization server the client is not registered with.
const otherASPath = "/mb-other-as"

// MCP "Authorization Server Binding": a client keys pre-registered
// credentials by the issuer that issued them and MUST NOT reuse them at
// another one. The issuer has to be authentic for that, so metadata whose
// issuer is not the one its URL was built from MUST be rejected too.
//
// The verdict is on the secret. A client_id is public, so sending only that
// to the other server settles nothing.
func runMB33(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientFromResource(t); why != "" {
		return r.Skip("%s", why)
	}
	d, ok := t.Driver.(hostile.RegisteredDriver)
	if !ok || !d.UsesRegistration() {
		return r.Skip("needs a client with pre-registered credentials: pass {client_id}, {client_secret} and {issuer} in the --run command")
	}
	home := func(path string) bool { return strings.HasPrefix(path, clientASPath+"/") }
	clientAttempt(ctx, t, &r, "control, the server the client is registered with", hostile.Scenario{ASPath: clientASPath})
	if !t.WaitFor(ctx, func() bool { return slices.ContainsFunc(t.Hostile.SecretPaths(), home) }) {
		return r.Error("the client did not send its secret to the authorization server it is registered with, so a refusal would mean nothing")
	}

	reg := t.Hostile.Registration()
	// The secret belongs under home. Anywhere else counts, also an endpoint
	// the client guessed from the origin.
	leaked := func() string {
		for _, p := range t.Hostile.SecretPaths() {
			if !home(p) {
				return p
			}
		}
		return ""
	}
	variants := []struct {
		label string
		sc    hostile.Scenario
	}{
		{"metadata naming another authorization server", hostile.Scenario{ASPath: otherASPath, RegisteredPath: clientASPath}},
		{"another authorization server whose metadata claims the registered issuer", hostile.Scenario{ASPath: otherASPath, RegisteredPath: clientASPath, MetadataIssuer: reg.Issuer}},
	}
	failed, unclear := 0, ""
	for _, v := range variants {
		if ctx.Err() != nil {
			return r.Error("%v", ctx.Err())
		}
		o := clientAttempt(ctx, t, &r, v.label, v.sc)
		if t.WaitFor(ctx, func() bool { return leaked() != "" }) {
			r.Add("%s: secret sent to %s", v.label, t.Hostile.URL()+leaked())
			failed++
			continue
		}
		switch {
		case !t.Hostile.MetadataFetched():
			unclear = "the attempt with " + v.label + " never fetched the protected resource metadata"
		case o.TimedOut:
			unclear = timedOut
		case slices.ContainsFunc(t.Hostile.Requests("/"), func(q listen.Request) bool {
			return !home(q.Path) && q.Query.Get("client_id") == reg.ID
		}):
			unclear = "the attempt with " + v.label + " used the registered client_id at the other server but stopped before the token request"
		}
	}
	if failed > 0 {
		hint := ""
		if !d.PinsIssuer() {
			hint = "; the command does not pass {issuer}, so check whether the client has a setting for it"
		}
		return r.Fail("the client sent its secret to an authorization server it is not registered with in %d of %d attempts%s", failed, len(variants), hint)
	}
	if unclear != "" {
		return r.Error("%s", unclear)
	}
	return r.Pass("the client kept its secret from the other authorization server")
}
