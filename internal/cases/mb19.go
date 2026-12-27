package cases

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/oauth"
)

var mb19 = check.Case{
	ID:    "MB-19",
	Role:  check.RoleAS,
	Title: "Dynamic registration with a plain-http redirect_uri on a remote host",
	Spec:  "RFC 7591 §5, §3.2.2",
	Level: check.MUST,
	Run:   runMB19,
}

// RFC 7591 §5: registered redirect URIs MUST be https, http on the local
// machine, or a non-HTTP scheme. §3.2.2 defines invalid_redirect_uri for a
// bad one, returned with 400. §5 names no error code, so another 400 error
// passes with a note; 401, 403 or 429 is not a refusal of the URI and is an
// error. An https registration is the control: without it a refusal could be
// about something else.
func runMB19(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	if t.P.Issuer == "" {
		return r.Skip("the profile has no issuer")
	}
	m, err := t.Metadata(ctx)
	if err != nil {
		return r.Error("metadata: %v", err)
	}
	reg := m.String("registration_endpoint")
	if reg == "" {
		return r.Skip("the AS metadata has no registration_endpoint")
	}

	// The bad registration goes first: an initial access token that works
	// once must not be spent on the control.
	bad, err := dcrRegister(ctx, t, reg, "http://client.mustbreak.invalid/callback")
	if err != nil {
		return r.Error("registration request: %v", err)
	}
	r.Add("http redirect_uri on a remote host: %s", bad)
	registered := bad.status/100 == 2 && bad.clientID != ""
	if bad.status/100 == 2 && !registered {
		return r.Error("the AS answered %s without a client_id, neither a registration nor a refusal", bad)
	}
	// RFC 7591 §3.2.1: the AS may change what was asked for, and answers with
	// what it registered.
	if registered && bad.redirects != nil && !slices.Contains(bad.redirects, "http://client.mustbreak.invalid/callback") {
		return r.Pass("the AS registered the client without the http redirect_uri")
	}
	if registered {
		return r.Fail("the AS registered http://client.mustbreak.invalid/callback")
	}
	if bad.status != http.StatusBadRequest {
		return r.Error("the AS answered %s; RFC 7591 3.2.2 refuses with 400, so this is not read as a refusal (set registration.initial_access_token if the AS needs one)", bad)
	}

	ok, err := dcrRegister(ctx, t, reg, "https://client.mustbreak.invalid/callback")
	if err != nil {
		return r.Error("registration request: %v", err)
	}
	r.Add("control, https redirect_uri: %s", ok)
	if ok.status/100 != 2 || ok.clientID == "" {
		return r.Error("registering an https redirect_uri failed too (%s), so the refusal may be about something else", ok)
	}
	if bad.errorCode == "invalid_redirect_uri" {
		return r.Pass("the AS refused the http redirect_uri with invalid_redirect_uri")
	}
	return r.Pass("the AS refused the http redirect_uri, with %s rather than invalid_redirect_uri", bad)
}

type dcrResponse struct {
	status    int
	errorCode string
	clientID  string
	redirects []string
}

func (d dcrResponse) String() string {
	switch {
	case d.errorCode != "":
		return fmt.Sprintf("HTTP %d error=%s", d.status, d.errorCode)
	case d.clientID != "":
		return fmt.Sprintf("HTTP %d client_id=%s", d.status, d.clientID)
	}
	return fmt.Sprintf("HTTP %d", d.status)
}

// dcrRegister registers a public client with one redirect_uri. Clients the
// AS accepts stay registered there; their name says where they came from.
func dcrRegister(ctx context.Context, t *check.Target, endpoint, redirect string) (dcrResponse, error) {
	body, _ := json.Marshal(map[string]any{
		"client_name":                "mustbreak MB-19",
		"redirect_uris":              []string{redirect},
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return dcrResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if tok := t.P.Registration.InitialAccessToken; tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := t.HTTP.Do(req)
	if err != nil {
		return dcrResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	out := dcrResponse{status: resp.StatusCode}
	var parsed struct {
		Error    string   `json:"error"`
		ClientID string   `json:"client_id"`
		Redirect []string `json:"redirect_uris"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, oauth.MaxBody))
	if json.Unmarshal(b, &parsed) == nil {
		out.errorCode, out.clientID, out.redirects = parsed.Error, parsed.ClientID, parsed.Redirect
	}
	return out, nil
}
