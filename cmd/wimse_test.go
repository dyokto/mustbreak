package cmd

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/oauth"
)

// A profile with only a wimse section and a key file is enough for rs.
func TestWIMSEProfile(t *testing.T) {
	signer := oauth.NewES256Signer()
	der, err := x509.MarshalECPrivateKey(signer.Key.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "wit.pem")
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { listen.JSON(w, 200, signer.JWKS()) }))
	defer jwks.Close()

	for _, tt := range []struct {
		vuln fixture.WorkloadVuln
		want map[string]int
		trip bool
	}{
		{fixture.WorkloadVuln{}, map[string]int{"pass": 5, "skip": 13, "fail": 0, "error": 0}, false},
		{fixture.WorkloadVuln{BearerHeader: true}, map[string]int{"pass": 4, "skip": 13, "fail": 1, "error": 0}, true},
	} {
		first, next := fixture.NewWorkload(jwks.URL, tt.vuln), fixture.NewWorkload(jwks.URL, tt.vuln)
		profile := filepath.Join(dir, "wimse.yaml")
		body := "wimse:\n  url: " + first.URL() + "\n  key: " + key + "\n  workload: wimse://" + fixture.TrustDomain + "/mustbreak\n  next_hop: { url: " + next.URL() + " }\n"
		if err := os.WriteFile(profile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := execute("rs", "--profile", profile, "--json", "--fail-on", "must")
		first.Close()
		next.Close()
		if errors.Is(err, errThreshold) != tt.trip || (err != nil && !tt.trip) {
			t.Fatalf("%+v: %v\n%s", tt.vuln, err, out)
		}
		var r struct{ Summary map[string]int }
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatal(err)
		}
		for k, n := range tt.want {
			if r.Summary[k] != n {
				t.Errorf("%+v: %s = %d, want %d", tt.vuln, k, r.Summary[k], n)
			}
		}
	}
}
