package fixture

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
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
	AnyAudience     bool // MB-03
	AcceptNone      bool // MB-18
	HS256Confusion  bool // MB-18: HS256 keyed with the AS's public key PEM
	PassThrough     bool // MB-04: forward the client's token upstream
	OpaqueRejectAll bool // control failure: no token is ever served
}

// RSConfig is how the RS is set up, not a weakness.
type RSConfig struct {
	// Audience is an aud the RS accepts besides its resource URL, as when an
	// RS is configured with an API identifier.
	Audience string
	// RefuseStatus answers refused tokens with this instead of 401.
	RefuseStatus int
}

// RS is an MCP server protected by TokenAS's tokens. tools/call calls
// Upstream with its own credential.
type RS struct {
	Server   *httptest.Server
	AS       *TokenAS
	Vuln     RSVuln
	Config   RSConfig
	Upstream string
}

func NewRS(as *TokenAS, v RSVuln) *RS {
	s := &RS{AS: as, Vuln: v}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.mcp)
	s.Server = httptest.NewServer(mux)
	return s
}

// Resource is the RS's resource identifier.
func (s *RS) Resource() string { return s.Server.URL + "/mcp" }
func (s *RS) Close()           { s.Server.Close() }

func (s *RS) valid(tok string) bool {
	if s.Vuln.OpaqueRejectAll {
		return false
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
		if _, err := oauth.VerifyRS256(tok, pub); err != nil {
			return false
		}
	case "none":
		if !s.Vuln.AcceptNone {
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
	if exp, _ := j.Claims["exp"].(float64); int64(exp) < time.Now().Unix() {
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
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !s.valid(tok) {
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
	}
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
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
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "fixture", "version": "0"},
		}
	case "tools/call":
		text := "no upstream"
		if s.Upstream != "" {
			req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, s.Upstream, nil)
			cred := "upstream-api-key"
			if s.Vuln.PassThrough {
				cred = tok
			}
			req.Header.Set("Authorization", "Bearer "+cred)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				text = string(b)
			}
		}
		result = map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}
	}
	listen.JSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
}
