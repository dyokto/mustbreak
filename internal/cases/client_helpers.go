package cases

import (
	"context"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/hostile"
)

// clientReady reports why a client case cannot run, "" when it can.
func clientReady(t *check.Target) string {
	if t.Hostile == nil || t.Driver == nil {
		return "client cases need the hostile server and a way to make the client connect"
	}
	return ""
}

// clientFromResource reports why a case that needs the client to start from
// the resource URL cannot run, "" when it can. A web client started from
// its login URL never reads protected resource metadata.
func clientFromResource(t *check.Target) string {
	if why := clientReady(t); why != "" {
		return why
	}
	if _, ok := t.Driver.(hostile.BrowserDriver); ok {
		return "needs a client that starts from the resource URL (--run or a manual connect), not --login-url"
	}
	return ""
}

// clientAttempt installs sc and makes the client connect once.
func clientAttempt(ctx context.Context, t *check.Target, r *check.Recorder, label string, sc hostile.Scenario) hostile.Outcome {
	t.Hostile.Set(sc)
	o := t.Driver.Connect(ctx, t.Hostile)
	r.Add("%s: %s", label, o.Detail)
	return o
}

// clientRedeemed reports whether any code the hostile AS issued in this
// attempt reached its token endpoint, waiting t.Wait for a late request.
func clientRedeemed(ctx context.Context, t *check.Target) bool {
	return t.WaitFor(ctx, func() bool {
		issued := map[string]bool{}
		for _, a := range t.Hostile.Authorizations() {
			issued[a.Code] = true
		}
		for _, c := range t.Hostile.Redeemed() {
			if issued[c] {
				return true
			}
		}
		return false
	})
}

// clientCodeRedeemed reports whether one specific code reached the token
// endpoint.
func clientCodeRedeemed(ctx context.Context, t *check.Target, code string) bool {
	return t.WaitFor(ctx, func() bool {
		for _, c := range t.Hostile.Redeemed() {
			if c == code {
				return true
			}
		}
		return false
	})
}
