package fixture

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dyokto/mustbreak/internal/oauth"
)

// TrustDomain is the only trust domain a Workload has anchors for.
const TrustDomain = "workloads.example"

// WorkloadVuln switches off one WIMSE refusal each.
type WorkloadVuln struct {
	BearerHeader    bool // MB-24: the WIT header alone authenticates
	BearerToken     bool // MB-24: Authorization: Bearer <WIT> authenticates
	AnyProofKey     bool // MB-24: the WPT signature is not checked
	IgnoreWTH       bool // MB-24
	AnyAudience     bool // MB-25, MB-26
	AudienceByHost  bool // MB-25: the Host header says which authority is ours
	AudienceByFwd   bool // MB-25: X-Forwarded-Host says so
	IgnorePath      bool // MB-25: only the origin of aud is compared
	IgnoreExpiry    bool // MB-27
	AnyIssuerKey    bool // MB-27: the WIT signature is not checked
	AnyTrustDomain  bool // MB-27
	NonURISubject   bool // MB-28
	SubjectUserinfo bool // MB-28
}

// WorkloadConfig is how the workload is set up, not a weakness.
type WorkloadConfig struct {
	// Audience is the aud it expects instead of its own URL.
	Audience string
	// Issuer, when set, is the only iss it accepts.
	Issuer string
	// StatusAfterFirst answers every request after the first one it served
	// with this, whatever the request carries.
	StatusAfterFirst int
	// Public serves requests that carry no credentials.
	Public bool
	// RouteByHost answers 404 to a Host that is not its own, as a proxy in
	// front of it would.
	RouteByHost bool
	// OnlyCaller, when set, is the only sub it authorizes; others get 403.
	OnlyCaller string
}

// Workload is a service that authenticates callers with a WIT and a WPT. It
// trusts the keys at JWKS for TrustDomain.
type Workload struct {
	Server *httptest.Server
	JWKS   string
	Vuln   WorkloadVuln
	Config WorkloadConfig
	served atomic.Bool
}

func NewWorkload(jwks string, v WorkloadVuln) *Workload {
	s := &Workload{JWKS: jwks, Vuln: v}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

func (s *Workload) URL() string { return s.Server.URL + "/orders" }
func (s *Workload) Close()      { s.Server.Close() }

func (s *Workload) serve(w http.ResponseWriter, r *http.Request) {
	if s.served.Load() && s.Config.StatusAfterFirst != 0 {
		w.WriteHeader(s.Config.StatusAfterFirst)
		return
	}
	if s.Config.RouteByHost && "http://"+r.Host != s.Server.URL {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if s.Config.Public {
		return
	}
	wit := r.Header.Get("Workload-Identity-Token")
	scheme, cred, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if s.Vuln.BearerToken && scheme == "Bearer" && s.validWIT(cred) != nil {
		return
	}
	claims := s.validWIT(wit)
	if claims == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if s.Vuln.BearerHeader && scheme == "" {
		return
	}
	if !strings.EqualFold(scheme, "WPT") || !s.validWPT(r, cred, wit, claims) {
		w.Header().Set("WWW-Authenticate", "WPT")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if s.Config.OnlyCaller != "" && claims["sub"] != s.Config.OnlyCaller {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	s.served.Store(true)
}

func (s *Workload) validWIT(wit string) map[string]any {
	j, err := oauth.ParseUnverified(wit)
	if err != nil || j.Header["typ"] != "wit+jwt" {
		return nil
	}
	sub, _ := j.Claims["sub"].(string)
	u, err := url.Parse(sub)
	switch {
	case err != nil:
		return nil
	case u.Scheme == "" || u.Host == "" || u.Path == "":
		if !s.Vuln.NonURISubject {
			return nil
		}
	case u.User != nil && !s.Vuln.SubjectUserinfo:
		return nil
	case u.Host != TrustDomain && !s.Vuln.AnyTrustDomain:
		return nil
	}
	if !s.Vuln.AnyIssuerKey && !s.anchored(wit) {
		return nil
	}
	if exp, _ := j.Claims["exp"].(float64); int64(exp) < time.Now().Unix() && !s.Vuln.IgnoreExpiry {
		return nil
	}
	if s.Config.Issuer != "" && j.Claims["iss"] != s.Config.Issuer {
		return nil
	}
	return j.Claims
}

func (s *Workload) anchored(wit string) bool {
	resp, err := http.Get(s.JWKS)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if json.NewDecoder(resp.Body).Decode(&set) != nil {
		return false
	}
	for _, k := range set.Keys {
		if _, err := oauth.VerifyJWK(wit, k); err == nil {
			return true
		}
	}
	return false
}

func (s *Workload) validWPT(r *http.Request, wpt, wit string, claims map[string]any) bool {
	cnf, _ := claims["cnf"].(map[string]any)
	jwk, _ := cnf["jwk"].(map[string]any)
	j, err := oauth.ParseUnverified(wpt)
	if err != nil || j.Header["typ"] != "wpt+jwt" || j.Header["alg"] != jwk["alg"] {
		return false
	}
	if _, err := oauth.VerifyJWK(wpt, jwk); err != nil && !s.Vuln.AnyProofKey {
		return false
	}
	if exp, _ := j.Claims["exp"].(float64); int64(exp) < time.Now().Unix() {
		return false
	}
	sum := sha256.Sum256([]byte(wit))
	if j.Claims["wth"] != base64.RawURLEncoding.EncodeToString(sum[:]) && !s.Vuln.IgnoreWTH {
		return false
	}
	return s.audience(r, j.Claims["aud"])
}

func (s *Workload) audience(r *http.Request, claim any) bool {
	aud, _ := claim.(string)
	want := s.URL()
	if s.Config.Audience != "" {
		want = s.Config.Audience
	}
	switch {
	case s.Vuln.AnyAudience, aud == want:
		return true
	case s.Vuln.AudienceByHost:
		return aud == "http://"+r.Host+r.URL.Path
	case s.Vuln.AudienceByFwd:
		return aud == "http://"+r.Header.Get("X-Forwarded-Host")+r.URL.Path
	case s.Vuln.IgnorePath:
		return strings.HasPrefix(aud, s.Server.URL+"/")
	}
	return false
}
