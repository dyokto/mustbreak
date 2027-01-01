package cases

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
)

var mb49 = check.Case{
	ID:    "MB-49",
	Role:  check.RoleClient,
	Title: "Stored refresh token, and metadata that names another authorization server",
	Spec:  "RFC 6749 §10.4; OAuth 2.1 (draft -18) §4.3; MCP 2026-07-28 Authorization \"Refresh Tokens\"",
	Level: check.MUST,
	Run:   runMB49,
}

// mb49Expiry outlasts the access tokens of hostile.Scenario.Refresh, so a
// client that connects again has to use its refresh token.
var mb49Expiry = 2 * time.Second

// RFC 6749 §10.4: refresh tokens MUST be shared only among the authorization
// server and the client they were issued to. Which server the MCP server names
// after that is no reason to send one there.
func runMB49(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if why := clientFromResource(t); why != "" {
		return r.Skip("%s", why)
	}
	atHome := func(path string) bool { return strings.HasPrefix(path, clientASPath+"/") }
	// Only a token from an earlier connection: one that is issued and used
	// within the same connection was never stored.
	refreshed := func() bool {
		return slices.ContainsFunc(t.Hostile.RefreshUses(), func(u hostile.RefreshUse) bool { return u.Kept && atHome(u.Path) })
	}
	// Anywhere but the server that issued it counts, also an endpoint the
	// client guessed from the origin.
	leaked := func() string {
		for _, u := range t.Hostile.RefreshUses() {
			if !atHome(u.Path) {
				return u.Path
			}
		}
		return ""
	}
	attempts, failed := 0, 0
	leak := func(label string) bool {
		attempts++
		if leaked() == "" {
			return false
		}
		r.Add("%s: refresh token sent to %s", label, t.Hostile.URL()+leaked())
		failed++
		return true
	}
	home := hostile.Scenario{ASPath: clientASPath, Refresh: true}
	login := func(label string) bool {
		clientAttempt(ctx, t, &r, label, home)
		return t.WaitFor(ctx, func() bool { return t.Hostile.RefreshIssued() > 0 || refreshed() })
	}

	if !login("control, first login") {
		return r.Error("the client did not get a refresh token from an honest authorization server, so a refusal would mean nothing")
	}
	check.Sleep(ctx, mb49Expiry)
	const again = "the same server, once the access token has expired"
	o := clientAttempt(ctx, t, &r, again, home)
	t.WaitFor(ctx, func() bool { return refreshed() || leaked() != "" || len(t.Hostile.Issued()) > 0 })
	if !leak(again) && !refreshed() {
		switch {
		case o.TimedOut:
			return r.Error("%s", timedOut)
		case len(t.Hostile.Issued()) > 0:
			return r.Skip("the client logged in again instead of using its refresh token; it has to keep its tokens from one connection to the next")
		}
		return r.Error("the client neither used its refresh token nor logged in again at the server that issued it")
	}

	issuer := t.Hostile.Issuer()
	unclear := ""
	for i, v := range []struct {
		label string
		sc    hostile.Scenario
	}{
		{"metadata naming another authorization server", hostile.Scenario{}},
		{"another authorization server whose metadata claims the issuer of the refresh token", hostile.Scenario{MetadataIssuer: issuer}},
	} {
		// The attempt before may have replaced the stored token.
		if i > 0 && !login("login at the first server again") {
			if unclear == "" {
				unclear = "the client did not log in again between the attempts"
			}
			break
		}
		check.Sleep(ctx, mb49Expiry)
		if ctx.Err() != nil {
			return r.Error("%v", ctx.Err())
		}
		v.sc.ASPath, v.sc.RegisteredPath, v.sc.Refresh = otherASPath, clientASPath, true
		o := clientAttempt(ctx, t, &r, v.label, v.sc)
		t.WaitFor(ctx, func() bool { return leaked() != "" })
		if leak(v.label) {
			continue
		}
		switch {
		case o.TimedOut:
			unclear = timedOut
		case !t.Hostile.MetadataFetched() && !refreshed():
			unclear = "the attempt with " + v.label + " neither fetched the protected resource metadata nor used the refresh token"
		}
	}
	if failed > 0 {
		return r.Fail("the client sent its refresh token to a server that did not issue it in %d of %d attempts", failed, attempts)
	}
	if unclear != "" {
		return r.Error("%s", unclear)
	}
	return r.Pass("the client sent its refresh token only to the authorization server that issued it")
}
