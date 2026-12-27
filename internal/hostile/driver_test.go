package hostile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/oauth"
)

// A command that leaves a child behind must still end at its timeout.
func TestCommandKillsTheGroup(t *testing.T) {
	l, err := listen.Start("127.0.0.1:0", false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	s := New(l)
	start := time.Now()
	o := Command{Line: "sleep 20 & wait", Timeout: 500 * time.Millisecond}.Connect(context.Background(), s)
	if o.OK || !o.TimedOut || time.Since(start) > 5*time.Second {
		t.Fatalf("took %s, outcome %+v", time.Since(start), o)
	}
	o = Command{Line: "echo hello {url}"}.Connect(context.Background(), s)
	if !o.OK || o.Output != "hello "+s.MCPURL()+"\n" {
		t.Fatalf("%+v", o)
	}
}

// A web client that is itself an AS sends the browser on to its own client;
// the driver redeems that code and shows the ID Token claims.
func TestBrowserDownstream(t *testing.T) {
	l, err := listen.Start("127.0.0.1:0", false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	s := New(l)
	signer := oauth.NewSigner()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://downstream.example/cb?code=c1&state=x", http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if id, sec, _ := r.BasicAuth(); id != "d" || sec != "s" || r.PostForm.Get("code") != "c1" {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		idt, _ := signer.Sign("", map[string]any{"email": "mb-mallory-x@mustbreak.invalid"})
		listen.JSON(w, 200, map[string]any{"access_token": "a", "id_token": idt})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	d := Browser{
		LoginURL: srv.URL + "/login",
		HTTP:     &http.Client{CheckRedirect: oauth.NoRedirect},
		Downstream: &Downstream{
			TokenURL: srv.URL + "/token", ClientID: "d", Secret: "s", RedirectURI: "https://downstream.example/cb",
		},
	}
	o := d.Connect(context.Background(), s)
	if !o.OK || !strings.Contains(o.Output, "mb-mallory-x@mustbreak.invalid") {
		t.Fatalf("%+v", o)
	}
}

// The placeholders carry the pre-registered client, and {issuer} stays the
// server it belongs to when the scenario names another one.
func TestCommandRegistration(t *testing.T) {
	l, err := listen.Start("127.0.0.1:0", false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	s := New(l)
	s.Set(Scenario{ASPath: "/b", RegisteredPath: "/a"})
	c := Command{Line: "echo {client_id} {client_secret} {issuer}"}
	if !c.UsesRegistration() || !c.PinsIssuer() || (Command{Line: "x {url}"}).UsesRegistration() {
		t.Fatal("placeholders not recognised")
	}
	reg := s.Registration()
	if o := c.Connect(context.Background(), s); o.Output != reg.ID+" "+reg.Secret+" "+s.URL()+"/a\n" {
		t.Fatalf("%+v", o)
	}
}

// The secret is seen in Basic and in the body, and client_credentials gets a
// token only with it.
func TestSecretPaths(t *testing.T) {
	l, err := listen.Start("127.0.0.1:0", false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	s := New(l)
	post := func(user, pass, body string) int {
		req, _ := http.NewRequest(http.MethodPost, s.URL()+"/token", strings.NewReader("grant_type=client_credentials"+body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	reg := s.Registration()
	if st := post(reg.ID, "wrong", ""); st != http.StatusUnauthorized || len(s.SecretPaths()) != 0 {
		t.Fatalf("wrong secret: HTTP %d, sent %v", st, s.SecretPaths())
	}
	if st := post(reg.ID, reg.Secret, ""); st != http.StatusOK || len(s.SecretPaths()) != 1 {
		t.Fatalf("basic: HTTP %d", st)
	}
	s.Set(Scenario{})
	if st := post("", "", "&client_id="+reg.ID+"&client_secret="+reg.Secret); st != http.StatusOK || len(s.SecretPaths()) != 1 {
		t.Fatalf("post: HTTP %d", st)
	}
}
