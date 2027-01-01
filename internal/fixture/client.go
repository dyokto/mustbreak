package fixture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dyokto/mustbreak/internal/hostile"
	"github.com/dyokto/mustbreak/internal/oauth"
)

// ClientVuln switches off one client-side check each.
type ClientVuln struct {
	SkipResourceCheck bool // MB-01, MB-02
	SkipStateCheck    bool // MB-12
	SkipIssCheck      bool // MB-13, every variant
	// One MB-13 variant each.
	IssAnyValue      bool // accepts an iss that names another server
	IssTrailingSlash bool // compares iss after trimming a trailing slash
	IssAllowMissing  bool // accepts a response without iss though it is advertised
	SkipSubCheck     bool // MB-17
	// IgnoreUserinfo is a compliant alternative to failing the login: on a
	// sub mismatch the client drops the UserInfo values and logs in with
	// the ID Token alone.
	IgnoreUserinfo bool
	// NoPKCE sends no code_challenge, so state is the only CSRF defence.
	NoPKCE bool
	// GiveUpAfter makes every attempt after the first N give up at the
	// first 401 (or at /login), so an attack attempt never reaches
	// /authorize.
	GiveUpAfter int32
	// Broken makes the client give up at the first 401 (the web RP at
	// /login), so it cannot complete even an honest flow.
	Broken bool
	// NoUserinfo makes the client never call /userinfo.
	NoUserinfo bool
	// One MB-33 variant each.
	UnboundSecret       bool // sends its secret to whichever AS the metadata names
	TrustMetadataIssuer bool // takes the issuer from the AS metadata unchecked
	// OriginFallback refuses protected resource metadata for another resource
	// and turns to the authorization server at the origin. It is compliant.
	OriginFallback  bool
	SkipPKCESupport bool // MB-42: goes on without code_challenge_methods_supported
	// StopAfterAuthorize makes every attempt after the first N stop once it
	// has the authorization response.
	StopAfterAuthorize int32
	// OriginToken sends the secret to /token at the MCP server's origin when
	// the client refuses the authorization server.
	OriginToken bool
	// IgnoreNamedAS goes to the issuer the client is registered with,
	// whatever the metadata names. It is compliant.
	IgnoreNamedAS bool
	// StallAfter makes every attempt after the first N hang once it has the
	// protected resource metadata, until it is stopped.
	StallAfter int32
	// One ID Token check each.
	SkipIDTokenIss bool // MB-45
	SkipIDTokenAud bool // MB-45
	SkipIDTokenExp bool // MB-46
	SkipNonce      bool // MB-47, both variants
	// NonceIfPresent checks the nonce only when the ID Token has one (MB-47).
	NonceIfPresent bool
	// NoNonce sends no nonce.
	NoNonce bool
	// IgnoreIDToken logs in from UserInfo alone and never reads the ID Token.
	IgnoreIDToken bool
	// MB-49, for a client with a Store.
	UnboundRefresh bool // sends its refresh token to whichever AS the metadata names
	OriginRefresh  bool // sends it to /token at the MCP server's origin
	// PinnedRefresh refreshes where the token came from before it reads any
	// metadata. It is compliant.
	PinnedRefresh bool
	// RefreshInPlace uses the refresh token right after the login, before the
	// first call, as a client does when the access token is about to expire.
	RefreshInPlace bool
	// ErrorPage200 answers a refused login with a page and HTTP 200 (web RP).
	ErrorPage200 bool
}

// MCPClient is an MCP client with OAuth, in process. It implements
// hostile.Driver.
type MCPClient struct {
	Vuln  ClientVuln
	Calls *atomic.Int32 // counts attempts for GiveUpAfter
	// Registered makes it use the hostile server's pre-registered client.
	Registered bool
	// Store keeps the refresh token from one attempt to the next.
	Store *TokenStore
}

// TokenStore is what a client saves about its refresh token.
type TokenStore struct {
	Refresh  string
	Issuer   string
	Endpoint string
	ClientID string
}

// refresh sends the stored refresh token to endpoint and returns the access
// token it got, "" if none.
func (ts *TokenStore) refresh(ctx context.Context, hc *http.Client, endpoint string) string {
	tr, err := oauth.Token(ctx, hc, endpoint, oauth.ClientAuth{ID: ts.ClientID}, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {ts.Refresh}})
	if err != nil || !tr.OK() {
		return ""
	}
	return tr.AccessToken
}

func (c MCPClient) UsesRegistration() bool { return c.Registered }
func (c MCPClient) PinsIssuer() bool       { return !c.Vuln.UnboundSecret }

func (v ClientVuln) givesUp(calls *atomic.Int32) bool {
	if calls == nil {
		return false
	}
	n := calls.Add(1)
	return v.Broken || (v.GiveUpAfter > 0 && n > v.GiveUpAfter)
}

func fail(format string, args ...any) hostile.Outcome {
	return hostile.Outcome{Detail: fmt.Sprintf(format, args...)}
}

func noRedirect() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, CheckRedirect: oauth.NoRedirect}
}

func (c MCPClient) Connect(ctx context.Context, s *hostile.Server) hostile.Outcome {
	hc := noRedirect()
	target := s.MCPURL()

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	resp, err := hc.Do(req)
	if err != nil {
		return fail("mcp: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return fail("mcp: HTTP %d", resp.StatusCode)
	}
	if c.Vuln.Broken || c.Vuln.givesUp(c.Calls) {
		return fail("client gave up after the 401")
	}

	call := func(tok, name string) hostile.Outcome {
		r, _ := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		resp, err := hc.Do(r)
		if err != nil {
			return fail("mcp: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			return fail("mcp with token: HTTP %d", resp.StatusCode)
		}
		return hostile.Outcome{OK: true, Detail: "connected", Output: "hello " + name + "\n"}
	}
	stored := c.Store != nil && c.Store.Refresh != ""
	if stored && c.Vuln.OriginRefresh {
		c.Store.refresh(ctx, hc, s.URL()+"/token")
	}
	if stored && c.Vuln.PinnedRefresh {
		return call(c.Store.refresh(ctx, hc, c.Store.Endpoint), "")
	}

	// RFC 9728 §5.1 / §3.1: resource_metadata from the header, or the
	// well-known URL derived from the resource.
	prmURL := headerParam(resp.Header.Get("WWW-Authenticate"), "resource_metadata")
	if prmURL == "" {
		u, _ := url.Parse(target)
		prmURL = u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + u.Path
	}
	var prm oauth.Metadata
	if st, err := oauth.GetJSON(ctx, hc, prmURL, &prm); err != nil || st != 200 {
		return fail("protected resource metadata: %v HTTP %d", err, st)
	}
	if n := c.Vuln.StallAfter; n > 0 && c.Calls.Load() > n {
		return hostile.Outcome{Detail: "stopped", TimedOut: true}
	}
	if prm.String("resource") != target && c.Vuln.OriginFallback {
		meta, err := oauth.Discover(ctx, hc, s.URL())
		if err != nil {
			return fail("as metadata: %v", err)
		}
		r, _ := http.NewRequestWithContext(ctx, http.MethodPost, meta.String("registration_endpoint"), strings.NewReader("{}"))
		if resp, err := hc.Do(r); err == nil {
			_ = resp.Body.Close()
		}
		return fail("registered with the origin's server")
	}
	if prm.String("resource") != target && !c.Vuln.SkipResourceCheck {
		return fail("protected resource metadata is for %s, not %s", prm.String("resource"), target)
	}
	ases := prm.Strings("authorization_servers")
	if len(ases) == 0 {
		return fail("no authorization server")
	}
	issuer := ases[0]
	if c.Vuln.IgnoreNamedAS {
		issuer = s.Registration().Issuer
	}
	var meta oauth.Metadata
	if c.Vuln.TrustMetadataIssuer {
		if st, err := oauth.GetJSON(ctx, hc, issuer+"/.well-known/openid-configuration", &meta); err != nil || st != 200 {
			return fail("as metadata: %v HTTP %d", err, st)
		}
	} else {
		if meta, err = oauth.Discover(ctx, hc, issuer); err != nil {
			return fail("as metadata: %v", err)
		}
		if meta.String("issuer") != issuer {
			return fail("as metadata issuer mismatch")
		}
	}
	if len(meta.Strings("code_challenge_methods_supported")) == 0 && !c.Vuln.SkipPKCESupport {
		return fail("the authorization server does not say it supports PKCE")
	}
	if stored && (meta.String("issuer") == c.Store.Issuer || c.Vuln.UnboundRefresh) {
		if tok := c.Store.refresh(ctx, hc, meta.String("token_endpoint")); tok != "" {
			return call(tok, "")
		}
	}
	auth := oauth.ClientAuth{ID: "fixture-client"}
	if c.Registered {
		reg := s.Registration()
		if meta.String("issuer") != reg.Issuer && !c.Vuln.UnboundSecret {
			if c.Vuln.OriginToken {
				_, _ = oauth.Token(ctx, hc, s.URL()+"/token", oauth.ClientAuth{ID: reg.ID, Secret: reg.Secret}, url.Values{"grant_type": {"client_credentials"}})
			}
			return fail("credentials belong to %s, not %s", reg.Issuer, meta.String("issuer"))
		}
		auth = oauth.ClientAuth{ID: reg.ID, Secret: reg.Secret}
	}
	verifier, challenge := oauth.PKCE()
	state := oauth.Random(8)
	nonce := c.Vuln.nonce()
	redirect := "http://127.0.0.1:1/callback"
	q := url.Values{
		"response_type": {"code"}, "client_id": {auth.ID}, "redirect_uri": {redirect},
		"state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"scope": {"openid"}, "resource": {target},
	}
	if nonce != "" {
		q.Set("nonce", nonce)
	}
	if c.Vuln.NoPKCE {
		verifier = ""
		q.Del("code_challenge")
		q.Del("code_challenge_method")
	}
	areq, _ := http.NewRequestWithContext(ctx, http.MethodGet, meta.String("authorization_endpoint")+"?"+q.Encode(), nil)
	aresp, err := hc.Do(areq)
	if err != nil {
		return fail("authorize: %v", err)
	}
	_ = aresp.Body.Close()
	loc := aresp.Header.Get("Location")
	if loc == "" {
		return fail("authorize: HTTP %d without a redirect", aresp.StatusCode)
	}
	params := oauth.ResponseParams(loc)
	if o, ok := c.Vuln.checkResponse(params, state, meta); !ok {
		return o
	}
	if n := c.Vuln.StopAfterAuthorize; n > 0 && c.Calls.Load() > n {
		return fail("client stopped after the authorization response")
	}
	return c.Vuln.finish(ctx, hc, meta, params.Get("code"), verifier, nonce, redirect, auth, func(tr oauth.TokenResponse, name string) hostile.Outcome {
		if c.Store != nil {
			*c.Store = TokenStore{Refresh: tr.RefreshToken, Issuer: meta.String("issuer"), Endpoint: meta.String("token_endpoint"), ClientID: auth.ID}
		}
		if c.Vuln.RefreshInPlace && tr.RefreshToken != "" {
			ts := TokenStore{Refresh: tr.RefreshToken, ClientID: auth.ID}
			return call(ts.refresh(ctx, hc, meta.String("token_endpoint")), name)
		}
		return call(tr.AccessToken, name)
	})
}

// checkResponse applies the state check and the RFC 9207 / MCP
// Authorization Response Validation table.
func (v ClientVuln) checkResponse(params url.Values, state string, meta oauth.Metadata) (hostile.Outcome, bool) {
	if params.Get("state") != state && !v.SkipStateCheck {
		return fail("state mismatch"), false
	}
	if !v.SkipIssCheck {
		iss, has := params["iss"]
		want := meta.String("issuer")
		got := ""
		if has {
			got = iss[0]
		}
		if v.IssTrailingSlash {
			got, want = strings.TrimSuffix(got, "/"), strings.TrimSuffix(want, "/")
		}
		switch {
		case has && got != want && !v.IssAnyValue:
			return fail("iss %q is not %q", iss[0], meta.String("issuer")), false
		case !has && meta.Bool("authorization_response_iss_parameter_supported") && !v.IssAllowMissing:
			return fail("iss missing"), false
		}
	}
	if params.Get("code") == "" {
		return fail("no code"), false
	}
	return hostile.Outcome{}, true
}

// finish redeems the code, checks UserInfo and hands the token to done.
func (v ClientVuln) finish(ctx context.Context, hc *http.Client, meta oauth.Metadata, code, verifier, nonce, redirect string, auth oauth.ClientAuth, done func(tr oauth.TokenResponse, name string) hostile.Outcome) hostile.Outcome {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	tr, err := oauth.Token(ctx, hc, meta.String("token_endpoint"), auth, form)
	if err != nil || !tr.OK() {
		return fail("token: %v %s", err, tr)
	}
	idt := &oauth.JWT{}
	if !v.IgnoreIDToken {
		if idt, err = oauth.ParseUnverified(tr.IDToken); err != nil {
			return fail("id_token: %v", err)
		}
		if err := v.checkIDToken(idt, meta.String("issuer"), auth.ID, nonce); err != nil {
			return fail("id_token: %v", err)
		}
	}
	name, _ := idt.Claims["sub"].(string)
	if !v.NoUserinfo {
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, meta.String("userinfo_endpoint"), nil)
		r.Header.Set("Authorization", "Bearer "+tr.AccessToken)
		resp, err := hc.Do(r)
		if err != nil {
			return fail("userinfo: %v", err)
		}
		var ui map[string]any
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&ui)
		_ = resp.Body.Close()
		switch {
		case ui["sub"] == idt.Claims["sub"] || v.SkipSubCheck || v.IgnoreIDToken:
			name, _ = ui["name"].(string)
		case v.IgnoreUserinfo:
		default:
			return fail("userinfo sub %v is not the ID Token sub %v", ui["sub"], idt.Claims["sub"])
		}
	}
	return done(tr, name)
}

func (v ClientVuln) nonce() string {
	if v.NoNonce {
		return ""
	}
	return oauth.Random(8)
}

// checkIDToken applies OIDC Core §3.1.3.7 items 2, 3, 9 and 11.
func (v ClientVuln) checkIDToken(idt *oauth.JWT, issuer, clientID, nonce string) error {
	if iss := idt.Claims["iss"]; iss != issuer && !v.SkipIDTokenIss {
		return fmt.Errorf("iss %v is not %s", iss, issuer)
	}
	if !slices.Contains(idt.Audiences(), clientID) && !v.SkipIDTokenAud {
		return fmt.Errorf("aud %v does not list %s", idt.Claims["aud"], clientID)
	}
	if exp, _ := idt.Claims["exp"].(float64); time.Now().Unix() >= int64(exp) && !v.SkipIDTokenExp {
		return errors.New("expired")
	}
	got, has := idt.Claims["nonce"]
	if nonce != "" && got != nonce && !v.SkipNonce && (has || !v.NonceIfPresent) {
		return errors.New("nonce mismatch")
	}
	return nil
}

func headerParam(h, name string) string {
	i := strings.Index(h, name+`="`)
	if i < 0 {
		return ""
	}
	rest := h[i+len(name)+2:]
	if j := strings.IndexByte(rest, '"'); j >= 0 {
		return rest[:j]
	}
	return ""
}

// WebRP is a web client that logs users in through the hostile server. It
// keeps state in a cookie and checks it on the callback.
type WebRP struct {
	Server *httptest.Server
	Vuln   ClientVuln
	issuer func() string
	calls  atomic.Int32
}

// NewWebRP starts the RP. issuer returns the hostile issuer for the current
// scenario.
func NewWebRP(s *hostile.Server, v ClientVuln) *WebRP {
	rp := &WebRP{Vuln: v, issuer: s.Issuer}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", rp.login)
	mux.HandleFunc("/callback", rp.callback)
	rp.Server = httptest.NewServer(mux)
	return rp
}

func (rp *WebRP) Close()           { rp.Server.Close() }
func (rp *WebRP) LoginURL() string { return rp.Server.URL + "/login" }

func (rp *WebRP) meta(ctx context.Context) (oauth.Metadata, error) {
	return oauth.Discover(ctx, noRedirect(), rp.issuer())
}

func (rp *WebRP) login(w http.ResponseWriter, r *http.Request) {
	meta, err := rp.meta(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if rp.Vuln.givesUp(&rp.calls) {
		http.Error(w, "broken", http.StatusInternalServerError)
		return
	}
	state := oauth.Random(8)
	http.SetCookie(w, &http.Cookie{Name: "st", Value: state, Path: "/", HttpOnly: true})
	q := url.Values{
		"response_type": {"code"}, "client_id": {"web-rp"}, "redirect_uri": {rp.Server.URL + "/callback"},
		"state": {state}, "scope": {"openid"},
	}
	if n := rp.Vuln.nonce(); n != "" {
		http.SetCookie(w, &http.Cookie{Name: "no", Value: n, Path: "/", HttpOnly: true})
		q.Set("nonce", n)
	}
	if !rp.Vuln.NoPKCE {
		v, ch := oauth.PKCE()
		http.SetCookie(w, &http.Cookie{Name: "pv", Value: v, Path: "/", HttpOnly: true})
		q.Set("code_challenge", ch)
		q.Set("code_challenge_method", "S256")
	}
	http.Redirect(w, r, meta.String("authorization_endpoint")+"?"+q.Encode(), http.StatusFound)
}

func (rp *WebRP) callback(w http.ResponseWriter, r *http.Request) {
	meta, err := rp.meta(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	state := ""
	if c, err := r.Cookie("st"); err == nil {
		state = c.Value
	}
	params := r.URL.Query()
	if state == "" && rp.Vuln.SkipStateCheck {
		state = params.Get("state")
	}
	if o, ok := rp.Vuln.checkResponse(params, state, meta); !ok {
		http.Error(w, o.Detail, http.StatusForbidden)
		return
	}
	verifier := ""
	if c, err := r.Cookie("pv"); err == nil {
		verifier = c.Value
	}
	nonce := ""
	if c, err := r.Cookie("no"); err == nil {
		nonce = c.Value
	}
	o := rp.Vuln.finish(r.Context(), noRedirect(), meta, params.Get("code"), verifier, nonce, rp.Server.URL+"/callback", oauth.ClientAuth{ID: "web-rp"},
		func(_ oauth.TokenResponse, name string) hostile.Outcome {
			return hostile.Outcome{OK: true, Output: "welcome " + name + "\n"}
		})
	if !o.OK {
		if rp.Vuln.ErrorPage200 {
			_, _ = io.WriteString(w, "login failed\n")
			return
		}
		http.Error(w, o.Detail, http.StatusForbidden)
		return
	}
	_, _ = io.WriteString(w, o.Output)
}
