package cases

import (
	"context"
	"fmt"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/profile"
)

var mb39 = check.Case{
	ID:    "MB-39",
	Role:  check.RoleAS,
	Title: "Authorization code redeemed by another client",
	Spec:  "RFC 6749 §4.1.3",
	Level: check.MUST,
	Run:   runMB39,
}

// RFC 6749 §4.1.3: the AS MUST ensure the code was issued to the
// authenticated client, or to the client_id in the request for a public one.
// The other client sends everything else right, code_verifier included.
func runMB39(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	pairs, stop := clientPairs(t, &r)
	if stop != nil {
		return *stop
	}
	_, authz, token, err := endpoints(ctx, t)
	if err != nil {
		return r.Error("metadata: %v", err)
	}
	for _, p := range pairs {
		code, verifier, _, err := codeFor(ctx, t, authz, p.owner, "S256", nil)
		if err != nil {
			return r.Error("could not get a code for %s: %v", p.owner.ID, err)
		}
		tr, err := redeem(ctx, t, token, p.owner, code, verifier)
		if err != nil {
			return r.Error("token request: %v", err)
		}
		r.Add("control, %s redeems its own code: %s", p.owner.ID, tr)
		if !tr.OK() {
			return r.Error("%s could not redeem its own code (%s); check it in the profile", p.owner.ID, tr)
		}
	}
	failed, unclear := 0, ""
	for _, p := range pairs {
		code, verifier, _, err := codeFor(ctx, t, authz, p.owner, "S256", nil)
		if err != nil {
			unclear = fmt.Sprintf("could not get a code for %s: %v", p.owner.ID, err)
			continue
		}
		thief := *p.other
		// The redirect_uri is the one the code is bound to, so only the
		// client is wrong.
		thief.RedirectURI = p.owner.RedirectURI
		tr, err := redeem(ctx, t, token, &thief, code, verifier)
		if err != nil {
			unclear = fmt.Sprintf("token request: %v", err)
			continue
		}
		r.Add("code of %s redeemed by %s: %s", p.owner.ID, p.other.ID, tr)
		switch {
		case tr.OK():
			failed++
		case !refused(tr):
			unclear = fmt.Sprintf("the request by the other client got %s, neither a token nor a refusal", tr)
		}
	}
	if failed > 0 {
		return r.Fail("%d of %d codes were redeemed by a client they were not issued to", failed, len(pairs))
	}
	if unclear != "" {
		return r.Error("%s", unclear)
	}
	return r.Pass("no code was redeemed by another client")
}

type clientPair struct{ owner, other *profile.Client }

// clientPairs is both of the profile's clients, each as the owner once.
func clientPairs(t *check.Target, r *check.Recorder) ([]clientPair, *check.Result) {
	a, b := t.P.ConfidentialClient, t.P.PublicClient
	if a == nil || b == nil || a.ID == b.ID {
		res := r.Skip("needs two clients: confidential_client and public_client in the profile")
		return nil, &res
	}
	return []clientPair{{a, b}, {b, a}}, nil
}
