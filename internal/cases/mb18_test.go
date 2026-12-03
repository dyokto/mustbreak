package cases

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
	"github.com/kanywst/mustbreak/internal/profile"
)

func TestMB18(t *testing.T) {
	tests := []struct {
		name string
		vuln fixture.RSVuln
		want check.Status
	}{
		{"compliant", fixture.RSVuln{}, check.Pass},
		{"alg none accepted", fixture.RSVuln{AcceptNone: true}, check.Fail},
		{"HS256 with the public key accepted", fixture.RSVuln{HS256Confusion: true}, check.Fail},
		{"valid token not served", fixture.RSVuln{OpaqueRejectAll: true}, check.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, p := rsFixture(t, tt.vuln)
			expect(t, mb18, newTarget(t, p), tt.want)
		})
	}
}

func TestMB18OpaqueTokenSkips(t *testing.T) {
	rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer opaque" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer rs.Close()
	p := &profile.Profile{Resource: rs.URL}
	p.RS.Request = "get"
	p.RS.Tokens.Valid = "opaque"
	res := expect(t, mb18, newTarget(t, p), check.Skip)
	if !strings.Contains(res.Detail, "not a JWT") {
		t.Fatal(res.Detail)
	}
}
