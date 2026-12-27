package cases

import (
	"context"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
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

const timedOut = "the client was still running when its time limit ended, so what it did not do proves nothing; raise --run-timeout"

const clientUnavailable = "the client answered with a rate limit or a gateway error, which says nothing about the response it got"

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

// clientIssued reports whether any code from this attempt was exchanged for
// a token (with the right code_verifier, when there was a challenge).
func clientIssued(ctx context.Context, t *check.Target) bool {
	return t.WaitFor(ctx, func() bool { return len(t.Hostile.Issued()) > 0 })
}

// clientCodeIssued reports whether one specific code got a token.
func clientCodeIssued(ctx context.Context, t *check.Target, code string) bool {
	return t.WaitFor(ctx, func() bool {
		for _, c := range t.Hostile.Issued() {
			if c == code {
				return true
			}
		}
		return false
	})
}

// clientReachedAuthorize reports whether the attempt got as far as the
// authorization endpoint. An attack attempt that did not proves nothing.
func clientReachedAuthorize(t *check.Target) bool {
	return len(t.Hostile.Authorizations()) > 0
}
