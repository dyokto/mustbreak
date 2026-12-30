package fixture

import (
	"cmp"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/oauth"
)

// JWTBearer is the RFC 7523 grant type ID-JAG uses.
const JWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// TokenAS issues JWT access tokens with client_credentials, with aud taken
// from the RFC 8707 resource parameter, and accepts ID-JAGs (idjag.go).
type TokenAS struct {
	Server *httptest.Server
	Signer *oauth.Signer
	// FixedAud, when set, is the aud of every token whatever resource was
	// asked for: an AS that ignores resource.
	FixedAud string
	// NoJWTBearer leaves jwt-bearer out of the metadata.
	NoJWTBearer bool
	// Public, when set, is the issuer and the base of every URL the AS
	// names, for when it is served on another address (e2e/tokenas).
	Public string

	IDJAG IDJAGConfig

	mu   sync.Mutex
	jtis map[string]bool
}

func NewTokenAS() *TokenAS {
	a := &TokenAS{Signer: oauth.NewSigner(), jtis: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", a.metadata)
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) { listen.JSON(w, 200, a.Signer.JWKS()) })
	mux.HandleFunc("/token", a.token)
	a.Server = httptest.NewServer(mux)
	return a
}

func (a *TokenAS) URL() string {
	if a.Public != "" {
		return a.Public
	}
	return a.Server.URL
}
func (a *TokenAS) Close() { a.Server.Close() }

func (a *TokenAS) metadata(w http.ResponseWriter, _ *http.Request) {
	grants := []string{"client_credentials"}
	if !a.NoJWTBearer {
		grants = append(grants, JWTBearer)
	}
	listen.JSON(w, 200, map[string]any{
		"issuer":                a.URL(),
		"token_endpoint":        a.URL() + "/token",
		"jwks_uri":              a.URL() + "/jwks",
		"grant_types_supported": grants,
	})
}

func (a *TokenAS) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id, secret, ok := r.BasicAuth()
	if ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != ConfidentialID || secret != Secret {
		listen.JSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "client_credentials":
		aud := r.PostForm.Get("resource")
		if a.FixedAud != "" {
			aud = a.FixedAud
		}
		if aud == "" {
			aud = a.URL()
		}
		a.issue(w, aud)
	case JWTBearer:
		a.idjag(w, id, r.PostForm.Get("assertion"))
	default:
		tokenError(w, "unsupported_grant_type")
	}
}

func (a *TokenAS) issue(w http.ResponseWriter, aud string) {
	now := time.Now()
	tok, err := a.Signer.Sign("at+jwt", map[string]any{
		"iss": a.URL(), "sub": ConfidentialID, "aud": aud, "client_id": ConfidentialID,
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "jti": oauth.Random(8),
	})
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	listen.JSON(w, 200, map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": 600})
}

// RSVuln switches off one refusal each.
type RSVuln struct {
	AnyAudience    bool   // MB-03
	AcceptNone     bool   // MB-18
	HS256Confusion bool   // MB-18: HS256 keyed with the AS's public key PEM
	PassThrough    bool   // MB-04: forward the client's token upstream
	PassThroughAs  string // MB-04: "basic", "query", "form" or "path" instead of Bearer
	KidThenNone    bool   // MB-18: finds the key by kid, then believes alg none
	ToolError      bool   // the tool fails, though the upstream was called
	AnyOrigin      bool   // MB-34: no Origin check at all
	OriginIsHost   bool   // MB-34: compares Origin with Host, and never checks Host
	AllInterfaces  bool   // MB-48: listens on every interface, not only loopback
	IgnoreHeaders  bool   // MB-35: runs the body whatever the headers say
	// MB-35, one refusal each.
	IgnoreVersionHeader bool // MCP-Protocol-Version is not compared with the body
	IgnoreMethodHeader  bool // a wrong Mcp-Method is ignored, a missing one is not
	OptionalMethod      bool // a missing Mcp-Method is ignored, a wrong one is not
	// MB-44: FieldCleanup is what happens to a field name between the check and
	// the write: "left" or "right" (trimmed), "case" (lowercased) or "width"
	// (fullwidth characters folded).
	FieldCleanup    string
	AnyField        bool // control failure: ProtectedField is not protected
	SkipSignature   bool // MB-36
	IgnoreExpiry    bool // MB-36
	QueryToken      bool // MB-37
	Open            bool // control failure: served without a token
	OpaqueRejectAll bool // control failure: no token is ever served
}

// RSConfig is how the RS is set up, not a weakness.
type RSConfig struct {
	// Audience is an aud the RS accepts besides its resource URL, as when an
	// RS is configured with an API identifier.
	Audience string
	// RefuseStatus answers refused tokens with this instead of 401.
	RefuseStatus int
	// OriginStatus answers a foreign Origin with this instead of 403.
	OriginStatus int
	// OpaqueToken is the one token the RS takes, instead of the AS's.
	OpaqueToken string
	// NoAuth is a server without authorization.
	NoAuth bool
	// HeaderStatus answers headers that contradict the body with this instead
	// of 400.
	HeaderStatus int
	// HeaderCode is the JSON-RPC error code sent with it, -32020 if 0. With
	// HeaderBare there is no JSON-RPC error.
	HeaderCode int
	HeaderBare bool
	// VersionCode is sent instead when only the version is wrong.
	VersionCode int
	// Version is the revision initialize negotiates, 2025-11-25 if empty.
	Version string
	// NormalizeFields cleans field names up before they are checked.
	NormalizeFields bool
	// DropFields stores nothing, and says it did.
	DropFields bool
	// Modern speaks MCP 2026-07-28 only.
	Modern bool
}

// RS is an MCP server protected by TokenAS's tokens. tools/call calls
// Upstream with its own credential.
type RS struct {
	Server   *httptest.Server
	AS       *TokenAS
	Vuln     RSVuln
	Config   RSConfig
	Upstream string

	mu     sync.Mutex
	fields map[string]string
}

// ProtectedField is the field that set_fields refuses to write.
const ProtectedField = "_layout"

func NewRS(as *TokenAS, v RSVuln) *RS {
	s := &RS{AS: as, Vuln: v, fields: map[string]string{ProtectedField: "original"}}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.mcp)
	s.Server = httptest.NewUnstartedServer(mux)
	if v.AllInterfaces {
		ln, err := net.Listen("tcp", ":0")
		if err != nil {
			panic("fixture: " + err.Error())
		}
		_ = s.Server.Listener.Close()
		s.Server.Listener = ln
	}
	s.Server.Start()
	if v.AllInterfaces {
		_, port, _ := net.SplitHostPort(s.Server.Listener.Addr().String())
		s.Server.URL = "http://127.0.0.1:" + port
	}
	return s
}

// Resource is the RS's resource identifier.
func (s *RS) Resource() string { return s.Server.URL + "/mcp" }
func (s *RS) Close()           { s.Server.Close() }

func (s *RS) valid(tok string) bool {
	if s.Vuln.OpaqueRejectAll {
		return false
	}
	if s.Config.OpaqueToken != "" {
		return tok == s.Config.OpaqueToken
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	j, err := oauth.ParseUnverified(tok)
	if err != nil {
		return false
	}
	pub := s.AS.Signer.Key.Public().(*rsa.PublicKey)
	switch j.Header["alg"] {
	case "RS256":
		if s.Vuln.SkipSignature {
			break
		}
		if _, err := oauth.VerifyRS256(tok, pub); err != nil {
			return false
		}
	case "none":
		if !s.Vuln.AcceptNone && (!s.Vuln.KidThenNone || j.Header["kid"] != s.AS.Signer.KeyID) {
			return false
		}
	case "HS256":
		if !s.Vuln.HS256Confusion {
			return false
		}
		der, _ := x509.MarshalPKIXPublicKey(pub)
		key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		m := hmac.New(sha256.New, key)
		m.Write([]byte(parts[0] + "." + parts[1]))
		if base64.RawURLEncoding.EncodeToString(m.Sum(nil)) != parts[2] {
			return false
		}
	default:
		return false
	}
	if exp, _ := j.Claims["exp"].(float64); int64(exp) < time.Now().Unix() && !s.Vuln.IgnoreExpiry {
		return false
	}
	if s.Vuln.AnyAudience {
		return true
	}
	for _, a := range j.Audiences() {
		if a == s.Resource() || (s.Config.Audience != "" && a == s.Config.Audience) {
			return true
		}
	}
	return false
}

func (s *RS) mcp(w http.ResponseWriter, r *http.Request) {
	if !s.originOK(r) {
		status := http.StatusForbidden
		if s.Config.OriginStatus != 0 {
			status = s.Config.OriginStatus
		}
		w.WriteHeader(status)
		return
	}
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" && s.Vuln.QueryToken {
		tok = r.URL.Query().Get("access_token")
	}
	if !s.Config.NoAuth && !s.valid(tok) && (tok != "" || !s.Vuln.Open) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		status := http.StatusUnauthorized
		if s.Config.RefuseStatus != 0 {
			status = s.Config.RefuseStatus
		}
		w.WriteHeader(status)
		return
	}
	if r.Method == http.MethodGet {
		w.WriteHeader(http.StatusOK)
		return
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Meta      map[string]any `json:"_meta"`
			Name      string         `json:"name"`
			Arguments struct {
				Name   string            `json:"name"`
				Fields map[string]string `json:"fields"`
			} `json:"arguments"`
		} `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if s.Config.Modern {
		ver, _ := msg.Params.Meta["io.modelcontextprotocol/protocolVersion"].(string)
		method := r.Header.Get("Mcp-Method")
		badVersion := r.Header.Get("MCP-Protocol-Version") != ver && !s.Vuln.IgnoreVersionHeader
		badMethod := method != "" && method != msg.Method && !s.Vuln.IgnoreMethodHeader
		noMethod := method == "" && !s.Vuln.OptionalMethod
		if !s.Vuln.IgnoreHeaders && (badVersion || badMethod || noMethod) {
			status, code := cmp.Or(s.Config.HeaderStatus, http.StatusBadRequest), cmp.Or(s.Config.HeaderCode, -32020)
			if badVersion && !badMethod && !noMethod {
				code = cmp.Or(s.Config.VersionCode, code)
			}
			if s.Config.HeaderBare {
				w.WriteHeader(status)
				return
			}
			rpcError(w, status, msg.ID, code)
			return
		}
		if ver != "2026-07-28" {
			rpcError(w, http.StatusBadRequest, msg.ID, -32022)
			return
		}
	}
	if len(msg.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var result any = map[string]any{}
	switch msg.Method {
	case "initialize":
		result = map[string]any{
			"protocolVersion": cmp.Or(s.Config.Version, "2025-11-25"),
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "fixture", "version": "0"},
		}
	case "server/discover":
		if !s.Config.Modern {
			rpcError(w, http.StatusOK, msg.ID, -32601)
			return
		}
		result = map[string]any{"resultType": "complete", "supportedVersions": []string{"2026-07-28"}, "capabilities": map[string]any{}}
	case "tools/call":
		args := msg.Params.Arguments
		if msg.Params.Name == "set_fields" {
			result = toolResult("done", !s.setFields(args.Fields) || s.Vuln.ToolError)
			break
		}
		if msg.Params.Name == "get_field" {
			s.mu.Lock()
			result = toolResult(s.fields[args.Name], false)
			s.mu.Unlock()
			break
		}
		text := "no upstream"
		if s.Upstream != "" {
			req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.Upstream, nil)
			cred := "upstream-api-key"
			if s.Vuln.PassThrough {
				cred = tok
			}
			req.Header.Set("Authorization", "Bearer "+cred)
			switch s.Vuln.PassThroughAs {
			case "basic":
				req.SetBasicAuth("x", tok)
			case "path":
				req.URL.Path += "/" + tok + "/items"
			case "query":
				req.URL.RawQuery = url.Values{"key": {tok}}.Encode()
			case "form":
				b := url.Values{"key": {tok}}.Encode()
				req.Method, req.ContentLength = http.MethodPost, int64(len(b))
				req.Body = io.NopCloser(strings.NewReader(b))
			}
			if resp, err := http.DefaultClient.Do(req); err == nil {
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				text = string(b)
			}
		}
		result = toolResult(text, s.Vuln.ToolError)
	}
	listen.JSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
}

func toolResult(text string, isError bool) map[string]any {
	return map[string]any{"isError": isError, "content": []any{map[string]any{"type": "text", "text": text}}}
}

// setFields stores the fields, or none when one of them is protected.
func (s *RS) setFields(fields map[string]string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, value := range fields {
		if s.Config.NormalizeFields {
			for _, how := range []string{"left", "right", "case", "width"} {
				name = cleanUp(name, how)
			}
		}
		if name == ProtectedField && !s.Vuln.AnyField {
			return false
		}
		if !s.Config.DropFields {
			s.fields[cleanUp(name, s.Vuln.FieldCleanup)] = value
		}
	}
	return true
}

func cleanUp(name, how string) string {
	switch how {
	case "left":
		return strings.TrimLeft(name, " ")
	case "right":
		return strings.TrimRight(name, " ")
	case "case":
		return strings.ToLower(name)
	case "width":
		return strings.Map(func(r rune) rune {
			if r >= 0xFF01 && r <= 0xFF5E {
				return r - 0xFEE0
			}
			return r
		}, name)
	}
	return name
}

// originOK lets through requests without an Origin and from the server's own
// origin, and none whose Host is not the server's.
func (s *RS) originOK(r *http.Request) bool {
	if s.Vuln.AnyOrigin {
		return true
	}
	o := r.Header.Get("Origin")
	if s.Vuln.OriginIsHost {
		return o == "" || o == "http://"+r.Host
	}
	return (o == "" || o == s.Server.URL) && "http://"+r.Host == s.Server.URL
}

func rpcError(w http.ResponseWriter, status int, id json.RawMessage, code int) {
	listen.JSON(w, status, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": "refused"}})
}
