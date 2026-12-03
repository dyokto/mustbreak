package cases

import (
	"strings"
	"testing"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/fixture"
)

func TestMB11(t *testing.T) {
	for _, tt := range []struct {
		name string
		vuln fixture.ASVuln
		want check.Status
	}{
		{"compliant", fixture.ASVuln{}, check.Pass},
		{"prefix match", fixture.ASVuln{PrefixRedirect: true}, check.Fail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := fixture.NewAS(tt.vuln)
			defer a.Close()
			expect(t, mb11, newTarget(t, asProfile(a)), tt.want)
		})
	}
}

func TestMB11ControlFailureIsError(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{})
	defer a.Close()
	p := asProfile(a)
	p.ConfidentialClient.RedirectURI = "https://client.example/unregistered"
	expect(t, mb11, newTarget(t, p), check.Error)
}

func TestRedirectVariants(t *testing.T) {
	vs, err := redirectVariants("https://client.example/callback")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"trailing slash":     "https://client.example/callback/",
		"letter case":        "https://client.example/CALLBACK",
		"extra path segment": "https://client.example/callback/mustbreak",
		"added query":        "https://client.example/callback?mustbreak=1",
	}
	if len(vs) != len(want) {
		t.Fatalf("got %d variants, want %d", len(vs), len(want))
	}
	for _, v := range vs {
		if want[v.name] != v.uri {
			t.Errorf("%s: got %s, want %s", v.name, v.uri, want[v.name])
		}
	}
}

// Each MB-11 variant has a knob that fails it on its own.
func TestMB11LetterCase(t *testing.T) {
	a := fixture.NewAS(fixture.ASVuln{FoldCase: true})
	defer a.Close()
	res := expect(t, mb11, newTarget(t, asProfile(a)), check.Fail)
	if !strings.Contains(res.Detail, "1 of 4") {
		t.Fatalf("want only the letter-case variant to fail: %s", res.Detail)
	}
}
