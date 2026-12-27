package cases

import (
	"context"
	"errors"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb09 = check.Case{
	ID:    "MB-09",
	Role:  check.RoleAS,
	Title: "Public client with code_challenge_method=plain or no code_challenge",
	Spec:  "OAuth 2.1 (draft -18) §4.1.1, §4.1.2.1, §7.5.2",
	Level: check.MUST,
	Run:   runMB09,
}

// OAuth 2.1 §4.1.2.1: the AS MUST reject requests without a code_challenge
// from public clients (no error code named), and answers an unsupported
// code_challenge_method with invalid_request. §7.5.2 forbids plain. A code
// in either response fails the case; so does a redirected error other than
// invalid_request for plain. A page instead of a redirect counts as a
// refusal, since the S256 control proves the login runs through to a code.
func runMB09(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	c := t.P.PublicClient
	if c == nil {
		return r.Skip("the profile has no public_client")
	}
	_, authz, _, err := endpoints(ctx, t)
	if err != nil {
		return r.Error("metadata: %v", err)
	}
	if m, _ := t.Metadata(ctx); m.Has("code_challenge_methods_supported", "plain") {
		r.Add("metadata lists plain in code_challenge_methods_supported")
	}

	if _, _, res, err := codeFor(ctx, t, authz, c, "S256", nil); err != nil {
		r.Add("control, S256: %s", res.Summary())
		return r.Error("the public client got no code with S256 either (%v); check the profile's public_client and authorize settings", err)
	}
	r.Add("control, S256: code issued")

	failed, unclear := 0, error(nil)
	_, _, res, err := codeFor(ctx, t, authz, c, "plain", nil)
	if err != nil && !errors.Is(err, errNoCode) {
		unclear = err
	}
	r.Add("code_challenge_method=plain: %s", res.Summary())
	switch {
	case unclear != nil:
	case res.Code() != "":
		failed++
	case res.ReachedRedirect(c.RedirectURI) && res.Params.Get("error") != "invalid_request":
		r.Add("plain must be answered with invalid_request, got error=%q", res.Params.Get("error"))
		failed++
	}

	_, _, res, err = codeFor(ctx, t, authz, c, "", nil)
	if err != nil && !errors.Is(err, errNoCode) {
		unclear = err
	}
	r.Add("no code_challenge: %s", res.Summary())
	if res.Code() != "" {
		failed++
	}

	if failed > 0 {
		return r.Fail("%d of the two requests were not rejected as required", failed)
	}
	if unclear != nil {
		return r.Error("authorization request: %v", unclear)
	}
	return r.Pass("the AS rejected plain and a missing code_challenge from the public client")
}
