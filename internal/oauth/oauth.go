// Package oauth is the client side mustbreak needs to drive a target: read
// metadata, get a code without a human, call the token endpoint.
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Metadata is RFC 8414 / OIDC discovery, kept as a map so a case can read
// any field without the struct having to know it.
type Metadata map[string]any

func (m Metadata) String(k string) string {
	s, _ := m[k].(string)
	return s
}

func (m Metadata) Bool(k string) bool {
	b, _ := m[k].(bool)
	return b
}

func (m Metadata) Strings(k string) []string {
	raw, _ := m[k].([]any)
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (m Metadata) Has(k, v string) bool {
	for _, s := range m.Strings(k) {
		if s == v {
			return true
		}
	}
	return false
}

// WellKnown builds an RFC 8414 §3.1 style URL: the well-known segment goes
// between the host and the issuer's path.
func WellKnown(issuer, suffix string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil {
		return "", err
	}
	path := strings.TrimSuffix(u.Path, "/")
	u.Path = "/.well-known/" + suffix + path
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}

// Discover reads the AS metadata, trying RFC 8414 first and OIDC discovery
// (appended form, as OIDC defines it) second. Metadata whose issuer is not
// the one asked for is rejected (RFC 8414 §3.3); a trailing slash is
// forgiven, since it comes from the user's own configuration.
func Discover(ctx context.Context, hc *http.Client, issuer string) (Metadata, error) {
	var tries []string
	if u, err := WellKnown(issuer, "oauth-authorization-server"); err == nil {
		tries = append(tries, u)
	}
	tries = append(tries, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration")
	var lastErr error
	for _, u := range tries {
		var m Metadata
		status, err := GetJSON(ctx, hc, u, &m)
		if err == nil && status == http.StatusOK && m.String("issuer") != "" {
			// RFC 8414 §3.3: metadata for another issuer is not used, and
			// the client secrets would go to the endpoints it names.
			if strings.TrimSuffix(m.String("issuer"), "/") == strings.TrimSuffix(issuer, "/") {
				return m, nil
			}
			err = fmt.Errorf("GET %s: metadata names issuer %q", u, m.String("issuer"))
		}
		if err == nil {
			err = fmt.Errorf("GET %s: HTTP %d", u, status)
			// The document is there but not now. The other one may lack fields
			// a case reads, and would turn an outage into a skip.
			if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
				return nil, err
			}
		}
		lastErr = err
	}
	return nil, fmt.Errorf("no authorization server metadata for %s: %w", issuer, lastErr)
}

// MaxBody caps what mustbreak reads from any target response.
const MaxBody = 1 << 20

func GetJSON(ctx context.Context, hc *http.Client, u string, v any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, json.Unmarshal(b, v)
}

// TokenResponse is what the token endpoint sent back, success or error.
type TokenResponse struct {
	Status      int
	Error       string
	Description string
	AccessToken string
	IDToken     string
	// RefreshToken is "" when none was issued.
	RefreshToken string
	Raw          map[string]any
}

func (t TokenResponse) String() string {
	if t.Error != "" {
		return fmt.Sprintf("HTTP %d error=%s", t.Status, t.Error)
	}
	if t.AccessToken != "" {
		return fmt.Sprintf("HTTP %d with an access token", t.Status)
	}
	return fmt.Sprintf("HTTP %d", t.Status)
}

// OK reports a token was issued.
func (t TokenResponse) OK() bool { return t.Status == http.StatusOK && t.AccessToken != "" }

// ClientAuth is how a client authenticates at the token endpoint.
type ClientAuth struct {
	ID     string
	Secret string
	Method string // client_secret_basic (default), client_secret_post, none
}

func (c ClientAuth) apply(req *http.Request, form url.Values) {
	switch {
	case c.Secret == "" || c.Method == "none":
		form.Set("client_id", c.ID)
	case c.Method == "client_secret_post":
		form.Set("client_id", c.ID)
		form.Set("client_secret", c.Secret)
	default:
		// RFC 6749 §2.3.1: form-encode before base64.
		req.SetBasicAuth(url.QueryEscape(c.ID), url.QueryEscape(c.Secret))
	}
}

// Token posts a token request.
func Token(ctx context.Context, hc *http.Client, endpoint string, auth ClientAuth, form url.Values) (TokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return TokenResponse{}, err
	}
	auth.apply(req, form)
	req.Body = io.NopCloser(strings.NewReader(form.Encode()))
	req.ContentLength = int64(len(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return TokenResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	out := TokenResponse{Status: resp.StatusCode}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	if err := json.Unmarshal(b, &out.Raw); err != nil {
		return out, nil
	}
	out.Error, _ = out.Raw["error"].(string)
	out.Description, _ = out.Raw["error_description"].(string)
	out.AccessToken, _ = out.Raw["access_token"].(string)
	out.IDToken, _ = out.Raw["id_token"].(string)
	out.RefreshToken, _ = out.Raw["refresh_token"].(string)
	return out, nil
}

// PKCE returns a fresh verifier and its S256 challenge (RFC 7636 §4.1, §4.2).
func PKCE() (verifier, challenge string) {
	verifier = Random(32)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// Random returns n random bytes, base64url encoded.
func Random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func NoRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
