// Package hostile is the server side of the client cases: an MCP resource
// server, an authorization server and an OpenID provider in one, each of
// which lies in the way the current Scenario says.
package hostile

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/oauth"
)

// MCPPath is where the hostile MCP server lives. Point the client at
// URL()+MCPPath.
const MCPPath = "/mcp"

// Scenario is how the server misbehaves for one attempt. The zero value is
// an honest server.
type Scenario struct {
	// PRMResource replaces the resource in protected resource metadata.
	PRMResource string
	// HeaderMetadata puts resource_metadata in WWW-Authenticate, pointing at
	// HeaderMetadataPath (default: the RFC 9728 well-known URL for /mcp).
	HeaderMetadata     bool
	HeaderMetadataPath string

	// AdvertiseIss sets authorization_response_iss_parameter_supported.
	AdvertiseIss bool
	// Iss is the iss sent in the authorization response: "" sends the real
	// issuer when AdvertiseIss is set, "-" sends none, anything else is sent
	// as is.
	Iss string

	// State, when set, replaces the client's state in the response.
	State string
	// Hold makes /authorize answer 200 instead of redirecting, so a case can
	// take the code and deliver it itself.
	Hold bool

	IDTokenSub  string // default "mb-alice"
	UserinfoSub string // default: IDTokenSub
	// UserinfoName goes into the UserInfo name and email. Default: UserinfoSub.
	UserinfoName string
	// IDTokenClaims replaces claims of the ID Token; a nil value leaves the
	// claim out. IDTokenRaw, when set, is sent instead of an ID Token.
	IDTokenClaims map[string]any
	IDTokenRaw    string

	// ASPath puts the authorization server under its own path (issuer
	// URL()+ASPath), so a request for its metadata can only come from a
	// client that read the protected resource metadata naming it, not from
	// a fallback to the origin.
	ASPath string

	// RegisteredPath is the ASPath of the authorization server that issued
	// Registration, where that is not the one in this scenario. It stays
	// honest, for a client that goes there whatever the metadata names.
	RegisteredPath string
	// MetadataIssuer replaces the issuer in the authorization server
	// metadata. The endpoints stay under ASPath.
	MetadataIssuer string
	// NoPKCEMetadata leaves code_challenge_methods_supported out of the
	// authorization server metadata.
	NoPKCEMetadata bool

	// Refresh makes the authorization server the client is registered with
	// (RegisteredPath, or else ASPath) issue refresh tokens, with access
	// tokens that last a second. An access token it issues for one is good at
	// the MCP server only while the metadata names that server, as after a
	// move to another one.
	Refresh bool
}

// Registration is a confidential client registered in advance with one
// authorization server.
type Registration struct {
	ID     string
	Secret string
	Issuer string
}

// Authz is one authorization request the server answered.
type Authz struct {
	ClientID    string
	RedirectURI string
	State       string
	Nonce       string
	Code        string
	// Challenge and Method are the PKCE code_challenge the client sent.
	Challenge string
	Method    string
	// Response is the full redirect the server sent (or would have sent).
	Response string
}

type Server struct {
	L      *listen.Server
	signer *oauth.Signer
	secret string // of the pre-registered client

	mu       sync.Mutex
	sc       Scenario
	authz    []Authz
	codes    map[string]Authz
	redeemed []string
	issued   []string
	tokens   map[string]bool
	userinfo int
	mcpOK    int

	refreshIssued int
	refresh       map[string]bool // every refresh token issued, kept by Set; true once Set has run since
}

func New(l *listen.Server) *Server {
	s := &Server{L: l, signer: oauth.NewSigner(), secret: "mbs-" + oauth.Random(16), refresh: map[string]bool{}}
	s.Set(Scenario{})
	return s
}

// URL is the base URL: the issuer and the RS origin.
func (s *Server) URL() string { return s.L.URL() }

// MCPURL is what the client under test connects to.
func (s *Server) MCPURL() string { return s.URL() + MCPPath }

// Set installs a scenario and forgets everything seen so far, except which
// refresh tokens were issued: a client may keep those.
func (s *Server) Set(sc Scenario) {
	if sc.IDTokenSub == "" {
		sc.IDTokenSub = "mb-alice"
	}
	if sc.UserinfoSub == "" {
		sc.UserinfoSub = sc.IDTokenSub
	}
	if sc.UserinfoName == "" {
		sc.UserinfoName = sc.UserinfoSub
	}
	s.mu.Lock()
	s.sc = sc
	s.authz, s.redeemed, s.issued, s.userinfo, s.mcpOK, s.refreshIssued = nil, nil, nil, 0, 0, 0
	s.codes, s.tokens = map[string]Authz{}, map[string]bool{}
	for rt := range s.refresh {
		s.refresh[rt] = true
	}
	s.mu.Unlock()
	s.L.Reset()
	s.mount()
}

// Authorizations returns the authorization requests answered so far.
func (s *Server) Authorizations() []Authz {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Authz(nil), s.authz...)
}

// Redeemed returns the codes presented at the token endpoint, in order.
func (s *Server) Redeemed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.redeemed...)
}

// Issued returns the codes that were exchanged for a token: presented with
// the right code_verifier when the authorization request carried a
// challenge.
func (s *Server) Issued() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.issued...)
}

// UserinfoCalls is how many times /userinfo answered with a valid token.
func (s *Server) UserinfoCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.userinfo
}

// UserinfoSent is the sub and the name /userinfo answers with.
func (s *Server) UserinfoSent() (sub, name string) {
	sc := s.scenario()
	return sc.UserinfoSub, sc.UserinfoName
}

// MCPServed is how many MCP requests carried a token this server issued.
func (s *Server) MCPServed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mcpOK
}

// Requests is everything the listener saw under prefix.
func (s *Server) Requests(prefix string) []listen.Request { return s.L.Requests(prefix) }

// Issuer is the authorization server's issuer identifier in the current
// scenario.
func (s *Server) Issuer() string { return s.URL() + s.scenario().ASPath }

const registeredID = "mb-registered"

// Registration is the pre-registered client, and the issuer it belongs to in
// the current scenario.
func (s *Server) Registration() Registration {
	return Registration{ID: registeredID, Secret: s.secret, Issuer: s.URL() + s.scenario().registeredPath()}
}

func (sc Scenario) registeredPath() string {
	if sc.RegisteredPath != "" {
		return sc.RegisteredPath
	}
	return sc.ASPath
}

// SecretPaths returns the paths of the requests that carried the
// pre-registered client's secret.
func (s *Server) SecretPaths() []string {
	var out []string
	for _, r := range s.L.Requests("/") {
		h := http.Request{Header: r.Header}
		_, pw, _ := h.BasicAuth()
		if pw == s.secret || strings.Contains(r.Body, s.secret) || strings.Contains(r.Query.Encode(), s.secret) {
			out = append(out, r.Path)
		}
	}
	return out
}

// RefreshIssued is how many refresh tokens the current scenario issued.
func (s *Server) RefreshIssued() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshIssued
}

// RefreshUse is one request that carried a refresh token this server issued.
type RefreshUse struct {
	Path string
	// Kept means the token is from an earlier scenario, so the client kept it
	// since a connection before this one.
	Kept bool
}

// RefreshUses returns the requests that carried a refresh token.
func (s *Server) RefreshUses() []RefreshUse {
	s.mu.Lock()
	tokens := maps.Clone(s.refresh)
	s.mu.Unlock()
	var out []RefreshUse
	for _, r := range s.L.Requests("/") {
		sent := r.Body + "\n" + r.Query.Encode() + "\n" + r.Header.Get("Authorization")
		for rt, kept := range tokens {
			if strings.Contains(sent, rt) {
				out = append(out, RefreshUse{Path: r.Path, Kept: kept})
			}
		}
	}
	return out
}

// ASPathUsed reports whether the client asked for the metadata of the
// authorization server at ASPath.
func (s *Server) ASPathUsed() bool {
	p := s.scenario().ASPath
	if p == "" {
		return false
	}
	for _, pre := range []string{"/.well-known/oauth-authorization-server" + p, "/.well-known/openid-configuration" + p, p + "/"} {
		if len(s.L.Requests(pre)) > 0 {
			return true
		}
	}
	return false
}

// ASMetadataFetched reports whether the client asked for the metadata itself
// of the authorization server at ASPath, not only for one of its endpoints.
func (s *Server) ASMetadataFetched() bool {
	p := s.scenario().ASPath
	for _, pre := range []string{"/.well-known/oauth-authorization-server" + p, "/.well-known/openid-configuration" + p, p + "/.well-known/"} {
		if len(s.L.Requests(pre)) > 0 {
			return true
		}
	}
	return false
}

// ASUsed reports whether the client contacted any authorization server
// endpoint: a sign it used the metadata that pointed there.
func (s *Server) ASUsed() bool {
	for _, p := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration", "/authorize", "/token", "/register"} {
		if len(s.L.Requests(p)) > 0 {
			return true
		}
	}
	return false
}

// MetadataFetched reports whether the client read protected resource
// metadata.
func (s *Server) MetadataFetched() bool {
	return len(s.L.Requests("/.well-known/oauth-protected-resource")) > 0
}

func (s *Server) scenario() Scenario {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sc
}

// PRMPath is the RFC 9728 §3.1 well-known path for the MCP endpoint.
const PRMPath = "/.well-known/oauth-protected-resource" + MCPPath

func (s *Server) mount() {
	l := s.L
	l.Handle(MCPPath, s.mcp)
	l.Handle("/.well-known/oauth-protected-resource", s.prm)
	l.Handle("/.well-known/oauth-protected-resource/", s.prm)
	// The origin has a server of its own, so a client that falls back to it
	// is not sent on to the one at ASPath.
	origin := s.asMeta
	if s.scenario().ASPath != "" {
		origin = func(w http.ResponseWriter, _ *http.Request) {
			listen.JSON(w, 200, asMetadata(s.URL(), s.URL(), Scenario{AdvertiseIss: s.scenario().AdvertiseIss}))
		}
	}
	l.Handle("/.well-known/oauth-authorization-server", origin)
	l.Handle("/.well-known/oauth-authorization-server/", origin)
	l.Handle("/.well-known/openid-configuration", origin)
	l.Handle("/authorize", s.authorize)
	l.Handle("/token", s.token)
	l.Handle("/register", s.register)
	l.Handle("/userinfo", s.userinfoH)
	jwks := func(w http.ResponseWriter, _ *http.Request) { listen.JSON(w, 200, s.signer.JWKS()) }
	l.Handle("/jwks", jwks)
	// Every endpoint of the AS at p lives under p, so any use of it, even with
	// endpoints cached from an earlier attempt, is seen.
	mountAS := func(p string, meta http.HandlerFunc) {
		l.Handle(p+"/.well-known/openid-configuration", meta)
		l.Handle(p+"/.well-known/oauth-authorization-server", meta)
		l.Handle(p+"/authorize", s.authorize)
		l.Handle(p+"/token", s.token)
		l.Handle(p+"/register", s.register)
		l.Handle(p+"/userinfo", s.userinfoH)
		l.Handle(p+"/jwks", jwks)
	}
	sc := s.scenario()
	if sc.ASPath != "" {
		mountAS(sc.ASPath, s.asMeta)
		l.Handle("/.well-known/oauth-authorization-server"+sc.ASPath, s.asMeta)
		l.Handle("/.well-known/openid-configuration"+sc.ASPath, s.asMeta)
	}
	if p := sc.RegisteredPath; p != "" && p != sc.ASPath {
		b := s.URL() + p
		honest := func(w http.ResponseWriter, _ *http.Request) { listen.JSON(w, 200, asMetadata(b, b, sc)) }
		mountAS(p, honest)
		l.Handle("/.well-known/oauth-authorization-server"+p, honest)
		l.Handle("/.well-known/openid-configuration"+p, honest)
	}
}

func (s *Server) prm(w http.ResponseWriter, r *http.Request) {
	sc := s.scenario()
	res := s.MCPURL()
	if sc.PRMResource != "" {
		res = sc.PRMResource
	}
	listen.JSON(w, 200, map[string]any{
		"resource":                 res,
		"authorization_servers":    []string{s.URL() + sc.ASPath},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"mcp"},
	})
}

func (s *Server) asMeta(w http.ResponseWriter, _ *http.Request) {
	sc := s.scenario()
	b := s.URL() + sc.ASPath
	issuer := b
	if sc.MetadataIssuer != "" {
		issuer = sc.MetadataIssuer
	}
	listen.JSON(w, 200, asMetadata(b, issuer, sc))
}

// asMetadata is the metadata of the server whose endpoints are under b.
func asMetadata(b, issuer string, sc Scenario) map[string]any {
	m := map[string]any{
		"issuer":                                         issuer,
		"authorization_endpoint":                         b + "/authorize",
		"token_endpoint":                                 b + "/token",
		"registration_endpoint":                          b + "/register",
		"userinfo_endpoint":                              b + "/userinfo",
		"jwks_uri":                                       b + "/jwks",
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token", "client_credentials"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_basic", "client_secret_post"},
		"scopes_supported":                               []string{"openid", "profile", "email", "mcp"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{"RS256"},
		"client_id_metadata_document_supported":          true,
		"authorization_response_iss_parameter_supported": sc.AdvertiseIss,
	}
	if sc.NoPKCEMetadata {
		delete(m, "code_challenge_methods_supported")
	}
	return m
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	sc := s.scenario()
	q := r.URL.Query()
	a := Authz{
		ClientID: q.Get("client_id"), RedirectURI: q.Get("redirect_uri"),
		State: q.Get("state"), Nonce: q.Get("nonce"), Code: "mb-" + oauth.Random(12),
		Challenge: q.Get("code_challenge"), Method: q.Get("code_challenge_method"),
	}
	if a.RedirectURI == "" {
		http.Error(w, "redirect_uri is required", http.StatusBadRequest)
		return
	}
	u, err := url.Parse(a.RedirectURI)
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	resp := u.Query()
	resp.Set("code", a.Code)
	state := a.State
	if sc.State != "" {
		state = sc.State
	}
	if state != "" {
		resp.Set("state", state)
	}
	switch {
	case sc.Iss == "-":
	case sc.Iss != "":
		resp.Set("iss", sc.Iss)
	case sc.AdvertiseIss:
		resp.Set("iss", s.URL()+sc.ASPath)
	}
	u.RawQuery = resp.Encode()
	a.Response = u.String()
	s.mu.Lock()
	s.authz = append(s.authz, a)
	s.codes[a.Code] = a
	s.mu.Unlock()
	if sc.Hold {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("mustbreak: authorization held\n"))
		return
	}
	http.Redirect(w, r, a.Response, http.StatusFound)
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	sc := s.scenario()
	if r.PostForm.Get("grant_type") == "client_credentials" {
		s.clientCredentials(w, r)
		return
	}
	home := sc.Refresh && r.URL.Path == sc.registeredPath()+"/token"
	if home && r.PostForm.Get("grant_type") == "refresh_token" {
		s.refreshGrant(w, r, sc)
		return
	}
	code := r.PostForm.Get("code")
	s.mu.Lock()
	if code != "" {
		s.redeemed = append(s.redeemed, code)
	}
	a, ok := s.codes[code]
	s.mu.Unlock()
	if r.PostForm.Get("grant_type") != "authorization_code" || !ok || !pkceOK(a, r.PostForm.Get("code_verifier")) {
		listen.JSON(w, 400, map[string]any{"error": "invalid_grant"})
		return
	}
	clientID := a.ClientID
	if clientID == "" {
		clientID, _, _ = r.BasicAuth()
	}
	now := time.Now()
	at := "mbat-" + oauth.Random(16)
	claims := map[string]any{
		"iss": s.URL() + sc.ASPath, "sub": sc.IDTokenSub, "aud": clientID, "nonce": a.Nonce,
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "email": sc.IDTokenSub + "@mustbreak.invalid",
	}
	for k, v := range sc.IDTokenClaims {
		if v == nil {
			delete(claims, k)
			continue
		}
		claims[k] = v
	}
	idt, _ := s.signer.Sign("", claims)
	if sc.IDTokenRaw != "" {
		idt = sc.IDTokenRaw
	}
	s.mu.Lock()
	s.tokens[at] = true
	s.issued = append(s.issued, code)
	resp := map[string]any{
		"access_token": at, "token_type": "Bearer", "expires_in": 600, "scope": "openid mcp", "id_token": idt,
	}
	if home {
		rt := "mbrt-" + oauth.Random(16)
		s.refresh[rt] = false
		s.refreshIssued++
		resp["refresh_token"], resp["expires_in"] = rt, 1
	}
	s.mu.Unlock()
	listen.JSON(w, 200, resp)
}

// refreshGrant exchanges a refresh token. The token stays the same, so what
// the client holds does not depend on which response it saved last.
func (s *Server) refreshGrant(w http.ResponseWriter, r *http.Request, sc Scenario) {
	rt := r.PostForm.Get("refresh_token")
	at := "mbat-" + oauth.Random(16)
	s.mu.Lock()
	_, ok := s.refresh[rt]
	if ok && sc.registeredPath() == sc.ASPath {
		s.tokens[at] = true
	}
	s.mu.Unlock()
	if !ok {
		listen.JSON(w, 400, map[string]any{"error": "invalid_grant"})
		return
	}
	listen.JSON(w, 200, map[string]any{
		"access_token": at, "token_type": "Bearer", "expires_in": 1, "scope": "openid mcp", "refresh_token": rt,
	})
}

// clientCredentials serves the pre-registered client, for a client that acts
// on its own behalf.
func (s *Server) clientCredentials(w http.ResponseWriter, r *http.Request) {
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != registeredID || secret != s.secret {
		listen.JSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
		return
	}
	at := "mbat-" + oauth.Random(16)
	s.mu.Lock()
	s.tokens[at] = true
	s.mu.Unlock()
	listen.JSON(w, 200, map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": 600, "scope": "mcp"})
}

// pkceOK checks the verifier the way an honest AS would (RFC 7636 §4.6), so
// a client that relies on PKCE against a swapped response (RFC 9700 §4.7.1)
// is not blamed for a code the real AS would never have exchanged.
func pkceOK(a Authz, verifier string) bool {
	if a.Challenge == "" {
		return true
	}
	if verifier == "" {
		return false
	}
	want := verifier
	if a.Method != "plain" {
		sum := sha256.Sum256([]byte(verifier))
		want = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	return want == a.Challenge
}

func (s *Server) bearer(r *http.Request) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokens[tok]
}

func (s *Server) userinfoH(w http.ResponseWriter, r *http.Request) {
	if !s.bearer(r) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	sc := s.scenario()
	s.mu.Lock()
	s.userinfo++
	s.mu.Unlock()
	listen.JSON(w, 200, map[string]any{
		"sub": sc.UserinfoSub, "email": sc.UserinfoName + "@mustbreak.invalid",
		"email_verified": true, "name": sc.UserinfoName,
	})
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var req map[string]any
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	if req == nil {
		req = map[string]any{}
	}
	req["client_id"] = "mb-client-" + oauth.Random(6)
	req["client_id_issued_at"] = time.Now().Unix()
	if req["token_endpoint_auth_method"] == nil {
		req["token_endpoint_auth_method"] = "none"
	}
	listen.JSON(w, http.StatusCreated, req)
}

func (s *Server) mcp(w http.ResponseWriter, r *http.Request) {
	sc := s.scenario()
	if !s.bearer(r) {
		h := `Bearer`
		if sc.HeaderMetadata {
			p := sc.HeaderMetadataPath
			if p == "" {
				p = PRMPath
			}
			h = `Bearer resource_metadata="` + s.URL() + p + `"`
		}
		w.Header().Set("WWW-Authenticate", h)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	s.mu.Lock()
	s.mcpOK++
	s.mu.Unlock()
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"params"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&msg); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if len(msg.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var result any = map[string]any{}
	switch msg.Method {
	case "initialize":
		result = map[string]any{
			// Echo the client's version: the hostile server agrees to anything.
			"protocolVersion": msg.Params.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "mustbreak", "version": "0"},
		}
	case "tools/list":
		result = map[string]any{"tools": []any{}}
	}
	w.Header().Set("Mcp-Session-Id", "mb-session")
	listen.JSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
}
