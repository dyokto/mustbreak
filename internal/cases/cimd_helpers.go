package cases

import (
	"context"
	"net/http"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/oauth"
	"github.com/dyokto/mustbreak/internal/profile"
)

// cimdSetup checks the AS advertises CIMD and that mustbreak's listener is
// up. A non-nil result means stop with it.
func cimdSetup(ctx context.Context, t *check.Target, r *check.Recorder) (string, *check.Result) {
	m, authz, _, err := endpoints(ctx, t)
	if err != nil {
		if t.P.Issuer == "" {
			res := r.Skip("the profile has no issuer")
			return "", &res
		}
		res := r.Error("metadata: %v", err)
		return "", &res
	}
	if !m.Bool("client_id_metadata_document_supported") {
		res := r.Skip("the AS metadata does not set client_id_metadata_document_supported")
		return "", &res
	}
	if authz == "" {
		res := r.Error("the AS metadata has no authorization_endpoint")
		return "", &res
	}
	if t.Listener == nil || t.PublicURL == "" {
		res := r.Error("mustbreak's listener is not running")
		return "", &res
	}
	return authz, nil
}

// cimdDoc is a valid Client ID Metadata Document for id.
func cimdDoc(id, redirect string) map[string]any {
	return map[string]any{
		"client_id":                  id,
		"client_name":                "mustbreak",
		"redirect_uris":              []string{redirect},
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
	}
}

// cimdServe mounts doc at path on the listener.
func cimdServe(t *check.Target, path string, doc any) {
	t.Listener.Handle(path, func(w http.ResponseWriter, _ *http.Request) { listen.JSON(w, 200, doc) })
}

// cimdAuthorize sends an authorization request (with S256) for the CIMD
// client id and its redirect_uri.
func cimdAuthorize(ctx context.Context, t *check.Target, authz, id, redirect string) (oauth.AuthzResult, error) {
	params := t.AuthzParams(&profile.Client{ID: id, RedirectURI: redirect})
	_, challenge := oauth.PKCE()
	params.Set("code_challenge", challenge)
	params.Set("code_challenge_method", "S256")
	return t.Authorize(ctx, authz, params)
}

// cimdFetched waits for the target to request path on the listener.
func cimdFetched(ctx context.Context, t *check.Target, path string) bool {
	return t.WaitFor(ctx, func() bool { return len(t.Listener.Requests(path)) > 0 })
}

// cimdAccepted reads an authorization response as "the AS took the client":
// it redirected to the client, or showed a page instead of an error.
func cimdAccepted(res oauth.AuthzResult, redirect string) bool {
	if res.ReachedRedirect(redirect) {
		return res.Params.Get("error") == ""
	}
	return res.RedirectedTo == "" && res.Walk.Status < 400
}

// cimdControl proves the AS fetches documents from the public URL and
// accepts a valid one. Without that, a refusal says nothing.
func cimdControl(ctx context.Context, t *check.Target, r *check.Recorder, authz, prefix string) (oauth.AuthzResult, *check.Result) {
	id := t.PublicURL + prefix + "/control.json"
	redirect := t.PublicURL + prefix + "/callback"
	cimdServe(t, prefix+"/control.json", cimdDoc(id, redirect))
	res, err := cimdAuthorize(ctx, t, authz, id, redirect)
	if err != nil {
		out := r.Error("control authorization request: %v", err)
		return res, &out
	}
	r.Add("control, valid document at %s: %s", id, res.Summary())
	if !cimdFetched(ctx, t, prefix+"/control.json") {
		out := r.Error("the AS never fetched a valid document from %s; this case needs a public_url the AS will fetch", t.PublicURL)
		return res, &out
	}
	if !cimdAccepted(res, redirect) {
		out := r.Error("the AS refused a valid document too (%s), so a refusal of the bad one says nothing", res.Summary())
		return res, &out
	}
	return res, nil
}

// cimdRefusal decides whether the AS refused a bad document, given how the
// control with a valid one ended. When the control redirected to its
// client, refusing means not redirecting (CIMD §6.1 forbids it even with an
// error). When the control ended on a page (a login form), only an error
// status reads as a refusal; another page cannot be told apart from the
// login, so the case cannot decide.
func cimdRefusal(control, attack oauth.AuthzResult, redirect string) (refused, decided bool) {
	if attack.ReachedRedirect(redirect) {
		return false, true
	}
	if noAnswer(attack.Walk.Status, "") {
		return false, false
	}
	if control.RedirectedTo != "" {
		return true, true
	}
	if attack.RedirectedTo == "" && attack.Walk.Status >= 400 {
		return true, true
	}
	return false, false
}
