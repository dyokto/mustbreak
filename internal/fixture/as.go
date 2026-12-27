// Package fixture holds the small reference targets the case tests run
// against: each one refuses what the spec says to refuse, and each knob in
// its Vuln struct turns one refusal off so the test can show the case fails.
package fixture

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/oauth"
)

// ASClient is a client registered at the fixture AS.
type ASClient struct {
	ID           string
	Secret       string // "" for a public client
	RedirectURIs []string
}

// ASVuln switches off one refusal each.
type ASVuln struct {
	// MB-09
	AllowPlain       bool
	AllowNoChallenge bool
	// MB-10
	SkipVerifierCheck     bool   // any verifier is accepted
	AllowMissingVerifier  bool   // a code issued with a challenge redeems without a verifier
	AllowUnsolicited      bool   // a verifier for a code issued without a challenge is ignored
	WrongVerifierErrorStr string // error code for a mismatch, default invalid_grant
	// MB-11
	PrefixRedirect bool // redirect_uri matched by prefix, not exactly
	FoldCase       bool // redirect_uri compared case-insensitively
	// MB-38, MB-39
	ReuseCode     bool // a code redeems more than once
	AnyClientCode bool // a code redeems for any client
	// MB-40, MB-41
	AnyClientRefresh  bool // a refresh token works for any client
	NoRefreshRotation bool // the same refresh token comes back and keeps working
	KeepOldRefresh    bool // rotated, but the old one keeps working
	// MB-05 to MB-08 (CIMD)
	FetchSpecialUse   bool // fetch client_id URLs on special-use addresses
	FollowRedirects   bool // follow redirects when fetching the document
	SkipClientIDCheck bool // accept a document whose client_id is not its URL
	NoSizeLimit       bool // read documents of any size
	// MB-21 to MB-23 (CIMD)
	AcceptNon200       bool // use a document served with a status other than 200
	AcceptSharedSecret bool // take a document that offers only shared-secret auth methods
	IgnoreGrantTypes   bool // take a document whose grant_types the AS does not support
	// MB-19 (DCR)
	AllowHTTPRedirect bool   // register plain-http redirect_uris on remote hosts
	DCRErrorStr       string // error code for a bad redirect_uri, default invalid_redirect_uri
}

type code struct {
	clientID  string
	redirect  string
	challenge string
	method    string
	used      bool
	offline   bool
}

// AS is an authorization server that auto-approves every request.
type AS struct {
	Server  *httptest.Server
	Mux     *http.ServeMux
	Clients map[string]*ASClient
	Vuln    ASVuln
	// Meta is extra metadata merged into the defaults.
	Meta map[string]any
	// Lookup resolves a client_id the AS has no registration for (CIMD).
	// Set it before the first request.
	Lookup func(id string) *ASClient
	// NoRefresh issues no refresh tokens. RefreshNeedsOffline issues them only
	// for a request with the offline_access scope.
	NoRefresh           bool
	RefreshNeedsOffline bool
	// RefreshOnly is the one client that may use refresh tokens, "" for all.
	RefreshOnly string
	// RefreshNotBefore makes refresh tokens JWTs that are refused until this
	// long after they are issued.
	RefreshNotBefore time.Duration

	mu    sync.Mutex
	codes map[string]*code
	// refresh maps a live refresh token to its client.
	refresh map[string]string
	wrap    func(http.Handler) http.Handler
}

// Wrap puts mw in front of every request, so a test can make the AS end on
// a login page or drop a connection without a knob for each.
func (a *AS) Wrap(mw func(http.Handler) http.Handler) {
	a.mu.Lock()
	a.wrap = mw
	a.mu.Unlock()
}

func (a *AS) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	mw := a.wrap
	a.mu.Unlock()
	if mw != nil {
		mw(a.Mux).ServeHTTP(w, r)
		return
	}
	a.Mux.ServeHTTP(w, r)
}

// Public and Confidential are the clients NewAS registers.
const (
	PublicID       = "public-client"
	ConfidentialID = "confidential-client"
	Secret         = "s3cret"
	RedirectURI    = "https://client.example/callback"
)

func NewAS(v ASVuln) *AS {
	a := &AS{
		Mux:     http.NewServeMux(),
		Vuln:    v,
		codes:   map[string]*code{},
		refresh: map[string]string{},
		Clients: map[string]*ASClient{
			PublicID:       {ID: PublicID, RedirectURIs: []string{RedirectURI}},
			ConfidentialID: {ID: ConfidentialID, Secret: Secret, RedirectURIs: []string{RedirectURI}},
		},
	}
	a.Mux.HandleFunc("/.well-known/oauth-authorization-server", a.metadata)
	a.Mux.HandleFunc("/authorize", a.authorize)
	a.Mux.HandleFunc("/token", a.token)
	a.Server = httptest.NewServer(http.HandlerFunc(a.serve))
	return a
}

func (a *AS) URL() string { return a.Server.URL }
func (a *AS) Close()      { a.Server.Close() }

func (a *AS) metadata(w http.ResponseWriter, _ *http.Request) {
	m := map[string]any{
		"issuer":                           a.URL(),
		"authorization_endpoint":           a.URL() + "/authorize",
		"token_endpoint":                   a.URL() + "/token",
		"response_types_supported":         []string{"code"},
		"grant_types_supported":            []string{"authorization_code", "refresh_token", "client_credentials"},
		"scopes_supported":                 []string{"openid", "offline_access"},
		"code_challenge_methods_supported": []string{"S256"},
	}
	for k, v := range a.Meta {
		m[k] = v
	}
	listen.JSON(w, 200, m)
}

func (a *AS) redirectOK(c *ASClient, uri string) bool {
	for _, r := range c.RedirectURIs {
		if r == uri || (a.Vuln.PrefixRedirect && strings.HasPrefix(uri, r)) || (a.Vuln.FoldCase && strings.EqualFold(r, uri)) {
			return true
		}
	}
	return false
}

func (a *AS) client(id string) *ASClient {
	if a.Lookup != nil {
		if c := a.Lookup(id); c != nil {
			return c
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Clients[id]
}

func (a *AS) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c := a.client(q.Get("client_id"))
	if c == nil {
		http.Error(w, "unknown client", http.StatusBadRequest)
		return
	}
	redirect := q.Get("redirect_uri")
	if redirect == "" && len(c.RedirectURIs) == 1 {
		redirect = c.RedirectURIs[0]
	}
	if !a.redirectOK(c, redirect) {
		http.Error(w, "redirect_uri does not match", http.StatusBadRequest)
		return
	}
	fail := func(e string) {
		u, _ := url.Parse(redirect)
		v := u.Query()
		v.Set("error", e)
		v.Set("state", q.Get("state"))
		v.Set("iss", a.URL())
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	}
	ch, method := q.Get("code_challenge"), q.Get("code_challenge_method")
	switch {
	case ch == "" && c.Secret == "" && !a.Vuln.AllowNoChallenge:
		fail("invalid_request")
		return
	case ch != "" && method == "plain" && !a.Vuln.AllowPlain:
		fail("invalid_request")
		return
	case ch != "" && method != "S256" && method != "plain":
		fail("invalid_request")
		return
	}
	id := oauth.Random(16)
	a.mu.Lock()
	a.codes[id] = &code{clientID: c.ID, redirect: redirect, challenge: ch, method: method, offline: strings.Contains(q.Get("scope"), "offline_access")}
	a.mu.Unlock()
	u, _ := url.Parse(redirect)
	v := u.Query()
	v.Set("code", id)
	v.Set("state", q.Get("state"))
	v.Set("iss", a.URL())
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func tokenError(w http.ResponseWriter, e string) {
	listen.JSON(w, http.StatusBadRequest, map[string]any{"error": e})
}

func (a *AS) authenticate(r *http.Request) *ASClient {
	id, secret, ok := r.BasicAuth()
	if ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	c := a.client(id)
	if c == nil || c.Secret != secret {
		return nil
	}
	return c
}

func (a *AS) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f := r.PostForm
	c := a.authenticate(r)
	if c == nil {
		listen.JSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
		return
	}
	switch f.Get("grant_type") {
	case "authorization_code":
		a.codeGrant(w, c, f)
	case "refresh_token":
		a.refreshGrant(w, c, f.Get("refresh_token"))
	case "client_credentials":
		listen.JSON(w, 200, map[string]any{"access_token": "at-" + oauth.Random(8), "token_type": "Bearer"})
	default:
		tokenError(w, "unsupported_grant_type")
	}
}

func (a *AS) codeGrant(w http.ResponseWriter, c *ASClient, f url.Values) {
	a.mu.Lock()
	cd := a.codes[f.Get("code")]
	if cd != nil && (!cd.used || a.Vuln.ReuseCode) {
		cd.used = true
	} else {
		cd = nil
	}
	a.mu.Unlock()
	if cd == nil || (cd.clientID != c.ID && !a.Vuln.AnyClientCode) || cd.redirect != f.Get("redirect_uri") {
		tokenError(w, "invalid_grant")
		return
	}
	verifier := f.Get("code_verifier")
	switch {
	case cd.challenge == "" && verifier != "" && !a.Vuln.AllowUnsolicited:
		tokenError(w, "invalid_grant")
		return
	case cd.challenge != "" && verifier == "" && !a.Vuln.AllowMissingVerifier:
		tokenError(w, "invalid_grant")
		return
	case cd.challenge != "" && verifier != "" && !a.Vuln.SkipVerifierCheck:
		want := verifier
		if cd.method == "S256" {
			sum := sha256.Sum256([]byte(verifier))
			want = base64.RawURLEncoding.EncodeToString(sum[:])
		}
		if want != cd.challenge {
			e := a.Vuln.WrongVerifierErrorStr
			if e == "" {
				e = "invalid_grant"
			}
			tokenError(w, e)
			return
		}
	}
	a.tokens(w, c, !a.NoRefresh && (a.RefreshOnly == "" || a.RefreshOnly == c.ID) && (cd.offline || !a.RefreshNeedsOffline))
}

// tokens answers with an access token, and a new refresh token for c.
func (a *AS) tokens(w http.ResponseWriter, c *ASClient, refresh bool) {
	out := map[string]any{"access_token": "at-" + oauth.Random(8), "token_type": "Bearer"}
	if refresh {
		rt := "rt-" + oauth.Random(8)
		if a.RefreshNotBefore > 0 {
			rt, _ = oauth.NewES256Signer().Sign("", map[string]any{"jti": rt, "nbf": time.Now().Add(a.RefreshNotBefore).Unix()})
		}
		a.mu.Lock()
		a.refresh[rt] = c.ID
		a.mu.Unlock()
		out["refresh_token"] = rt
	}
	listen.JSON(w, 200, out)
}

func (a *AS) refreshGrant(w http.ResponseWriter, c *ASClient, rt string) {
	if a.RefreshOnly != "" && c.ID != a.RefreshOnly {
		tokenError(w, "unauthorized_client")
		return
	}
	if j, err := oauth.ParseUnverified(rt); err == nil {
		if nbf, _ := j.Claims["nbf"].(float64); int64(nbf) > time.Now().Unix() {
			tokenError(w, "invalid_grant")
			return
		}
	}
	a.mu.Lock()
	owner, ok := a.refresh[rt]
	ok = ok && (owner == c.ID || a.Vuln.AnyClientRefresh)
	if ok && !a.Vuln.NoRefreshRotation && !a.Vuln.KeepOldRefresh {
		delete(a.refresh, rt)
	}
	a.mu.Unlock()
	if !ok {
		tokenError(w, "invalid_grant")
		return
	}
	a.tokens(w, c, !a.Vuln.NoRefreshRotation)
}
