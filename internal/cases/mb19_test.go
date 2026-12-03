package cases

import (
	"net/http"
	"strings"
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
)

func TestMB19(t *testing.T) {
	for _, tt := range []struct {
		name string
		vuln fixture.ASVuln
		want check.Status
	}{
		{"compliant", fixture.ASVuln{}, check.Pass},
		{"other error code", fixture.ASVuln{DCRErrorStr: "invalid_client_metadata"}, check.Pass},
		{"http accepted", fixture.ASVuln{AllowHTTPRedirect: true}, check.Fail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := fixture.NewAS(tt.vuln)
			defer a.Close()
			a.EnableDCR()
			res := expect(t, mb19, newTarget(t, asProfile(a)), tt.want)
			if tt.vuln.DCRErrorStr != "" && !strings.Contains(res.Detail, "rather than invalid_redirect_uri") {
				t.Errorf("detail does not note the error code: %s", res.Detail)
			}
		})
	}
}

func TestMB19NoRegistrationSkips(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	expect(t, mb19, newTarget(t, asProfile(a)), check.Skip)
}

func TestMB19ControlRefusedIsError(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	a.EnableDCR()
	a.Mux.HandleFunc("/register-closed", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	a.Meta["registration_endpoint"] = a.URL() + "/register-closed"
	expect(t, mb19, newTarget(t, asProfile(a)), check.Error)
}
