package hostile

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/kanywst/mustbreak/internal/listen"
	"github.com/kanywst/mustbreak/internal/mcp"
	"github.com/kanywst/mustbreak/internal/oauth"
)

// A client that sends its version only in the initialize params (as the
// go-sdk does) must get it back, or it drops the session.
func TestInitializeEchoesProtocolVersion(t *testing.T) {
	l, err := listen.Start("127.0.0.1:0", false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	s := New(l)
	s.mu.Lock()
	s.tokens["t"] = true
	s.mu.Unlock()
	c := &mcp.Client{HTTP: http.DefaultClient, URL: s.MCPURL(), Token: "t"}
	r, err := c.Call(context.Background(), "initialize", map[string]any{"protocolVersion": "2025-06-18"}, false)
	if err != nil || r.Status != http.StatusOK {
		t.Fatalf("initialize: %v %v", r, err)
	}
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(r.Result, &res); err != nil || res.ProtocolVersion != "2025-06-18" {
		t.Fatalf("got %q (%v)", res.ProtocolVersion, err)
	}
}

func TestTokenChecksPKCE(t *testing.T) {
	if !pkceOK(Authz{}, "") || !pkceOK(Authz{}, "x") {
		t.Fatal("no challenge: any request is fine")
	}
	v, ch := oauth.PKCE()
	a := Authz{Challenge: ch, Method: "S256"}
	if !pkceOK(a, v) || pkceOK(a, "") || pkceOK(a, v+"x") {
		t.Fatal("S256")
	}
	if !pkceOK(Authz{Challenge: "abc", Method: "plain"}, "abc") || pkceOK(Authz{Challenge: "abc", Method: "plain"}, "abd") {
		t.Fatal("plain")
	}
}

func TestASPathEndpoints(t *testing.T) {
	l, err := listen.Start("127.0.0.1:0", false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	s := New(l)
	s.Set(Scenario{ASPath: "/x"})
	var m oauth.Metadata
	if _, err := oauth.GetJSON(context.Background(), http.DefaultClient, s.URL()+"/x/.well-known/openid-configuration", &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"authorization_endpoint", "token_endpoint", "registration_endpoint", "userinfo_endpoint", "jwks_uri"} {
		if !strings.HasPrefix(m.String(k), s.URL()+"/x/") {
			t.Errorf("%s = %s, want it under /x", k, m.String(k))
		}
	}
	s.Set(Scenario{ASPath: "/x"})
	resp, err := http.Post(s.URL()+"/x/token", "application/x-www-form-urlencoded", strings.NewReader("grant_type=authorization_code&code=nope"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !s.ASPathUsed() {
		t.Fatal("a token request under ASPath must count as a use")
	}
}
