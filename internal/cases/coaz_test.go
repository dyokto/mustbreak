package cases

import (
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/profile"
)

var coazCases = []check.Case{mb29, mb30, mb31, mb32}

// coazFixture puts a gateway in front of the two servers mustbreak plays.
func coazFixture(t *testing.T, v fixture.GatewayVuln, c fixture.GatewayConfig) (*fixture.Gateway, *check.Target) {
	t.Helper()
	as := fixture.NewTokenAS()
	g := fixture.NewGateway(as, v)
	t.Cleanup(func() { g.Close(); as.Close() })
	tg := newTarget(t, &profile.Profile{
		Issuer:             as.URL(),
		Resource:           g.Resource(),
		ConfidentialClient: &profile.Client{ID: fixture.ConfidentialID, Secret: fixture.Secret},
	})
	l := withListener(t, tg, false)
	g.Config = c
	g.PDP = l.URL() + coazPDPPath
	g.Upstreams = []fixture.GatewayUpstream{
		{Prefix: "a_", ID: "https://a.example/mcp", URL: l.URL() + "/coaz/a/mcp"},
		{Prefix: "b_", ID: "https://b.example/mcp", URL: l.URL() + "/coaz/b/mcp"},
	}
	tg.P.RS.Gateway = &profile.Gateway{
		A: profile.GatewayServer{ID: "https://a.example/mcp", Prefix: "a_"},
		B: profile.GatewayServer{ID: "https://b.example/mcp", Prefix: "b_"},
	}
	return g, tg
}

// These call Run directly, so they see the verdict that check.Run reports as
// a skip while the binding is undecided.
func TestCOAZ(t *testing.T) {
	tests := []struct {
		name   string
		vuln   fixture.GatewayVuln
		config fixture.GatewayConfig
		fail   []check.Case // every other COAZ case passes
	}{
		{"replaces the server", fixture.GatewayVuln{}, fixture.GatewayConfig{}, nil},
		{"replaces it in resource.properties", fixture.GatewayVuln{}, fixture.GatewayConfig{InResource: true}, nil},
		{"mapping error for a wrong server", fixture.GatewayVuln{}, fixture.GatewayConfig{Verify: true}, nil},
		{"asks the PDP about the session too", fixture.GatewayVuln{}, fixture.GatewayConfig{AsksMore: true}, nil},
		{"asks the PDP which tools to list", fixture.GatewayVuln{}, fixture.GatewayConfig{FilterList: true}, nil},
		{"no server at all", fixture.GatewayVuln{NoServer: true}, fixture.GatewayConfig{}, coazCases},
		{"server from aud", fixture.GatewayVuln{ServerFromAud: true}, fixture.GatewayConfig{}, coazCases},
		{"declared server kept", fixture.GatewayVuln{TrustMapping: true}, fixture.GatewayConfig{}, []check.Case{mb30, mb32}},
		{"declared server kept in resource.properties", fixture.GatewayVuln{TrustMapping: true}, fixture.GatewayConfig{InResource: true}, []check.Case{mb30, mb32}},
		{"any configured server accepted", fixture.GatewayVuln{KnownServers: true}, fixture.GatewayConfig{}, []check.Case{mb30}},
		{"missing server not filled in", fixture.GatewayVuln{NoFill: true}, fixture.GatewayConfig{}, []check.Case{mb32}},
		{"denial ignored", fixture.GatewayVuln{IgnoreDenial: true}, fixture.GatewayConfig{}, []check.Case{mb29, mb30, mb32}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, tg := coazFixture(t, tt.vuln, tt.config)
			for _, c := range coazCases {
				want := check.Pass
				for _, f := range tt.fail {
					if f.ID == c.ID {
						want = check.Fail
					}
				}
				expect(t, c, tg, want)
			}
		})
	}
}

func TestCOAZVariants(t *testing.T) {
	t.Run("no gateway section", func(t *testing.T) {
		for _, c := range coazCases {
			expect(t, c, newTarget(t, &profile.Profile{}), check.Skip)
		}
	})
	t.Run("a gateway that never asks the PDP", func(t *testing.T) {
		_, tg := coazFixture(t, fixture.GatewayVuln{}, fixture.GatewayConfig{NoPDP: true})
		for _, c := range coazCases {
			expect(t, c, tg, check.Error)
		}
	})
	t.Run("a refusal for another reason proves nothing", func(t *testing.T) {
		_, tg := coazFixture(t, fixture.GatewayVuln{}, fixture.GatewayConfig{RefuseDeclared: true})
		expect(t, mb30, tg, check.Error)
		expect(t, mb32, tg, check.Error)
	})
	t.Run("identifiers that are not the gateway's", func(t *testing.T) {
		_, tg := coazFixture(t, fixture.GatewayVuln{}, fixture.GatewayConfig{})
		tg.P.RS.Gateway.B.ID += "/"
		for _, c := range coazCases {
			expect(t, c, tg, check.Error)
		}
	})
	t.Run("aud that names an upstream server", func(t *testing.T) {
		g, tg := coazFixture(t, fixture.GatewayVuln{}, fixture.GatewayConfig{})
		g.Upstreams[0].ID, tg.P.RS.Gateway.A.ID = g.Resource(), g.Resource()
		expect(t, mb31, tg, check.Skip)
	})
	t.Run("servers that cannot be told apart", func(t *testing.T) {
		_, tg := coazFixture(t, fixture.GatewayVuln{}, fixture.GatewayConfig{})
		tg.P.RS.Gateway.B.Prefix = "a_"
		expect(t, mb29, tg, check.Error)
	})
}
