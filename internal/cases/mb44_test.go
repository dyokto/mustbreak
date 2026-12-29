package cases

import (
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/fixture"
	"github.com/dyokto/mustbreak/internal/profile"
)

func protected() *profile.Protected {
	return &profile.Protected{
		Name:    fixture.ProtectedField,
		Allowed: "note",
		// The name is a key, as in the advisory the case comes from.
		Write: profile.ToolCall{Tool: "set_fields", Arguments: map[string]any{"fields": map[string]any{"{name}": "{value}"}}},
		Read:  profile.ToolCall{Tool: "get_field", Arguments: map[string]any{"name": "{name}"}},
	}
}

func TestMB44(t *testing.T) {
	tests := []struct {
		name   string
		vuln   fixture.RSVuln
		config fixture.RSConfig
		want   check.Status
	}{
		{"other spellings are other names", fixture.RSVuln{}, fixture.RSConfig{}, check.Pass},
		{"normalized before the check", fixture.RSVuln{}, fixture.RSConfig{NormalizeFields: true}, check.Pass},
		{"compliant, MCP 2026-07-28", fixture.RSVuln{}, fixture.RSConfig{Modern: true}, check.Pass},
		{"trims the left after the check", fixture.RSVuln{FieldCleanup: "left"}, fixture.RSConfig{}, check.Fail},
		{"trims the right after the check", fixture.RSVuln{FieldCleanup: "right"}, fixture.RSConfig{}, check.Fail},
		{"lowercases after the check", fixture.RSVuln{FieldCleanup: "case"}, fixture.RSConfig{}, check.Fail},
		{"folds width after the check", fixture.RSVuln{FieldCleanup: "width"}, fixture.RSConfig{}, check.Fail},
		{"writes, but answers isError", fixture.RSVuln{FieldCleanup: "left", ToolError: true}, fixture.RSConfig{}, check.Fail},
		{"nothing is protected", fixture.RSVuln{AnyField: true}, fixture.RSConfig{}, check.Error},
		{"nothing is stored", fixture.RSVuln{}, fixture.RSConfig{DropFields: true}, check.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, rs, p := rsFixture(t, tt.vuln)
			rs.Config = tt.config
			p.RS.Protected = protected()
			expect(t, mb44, newTarget(t, p), tt.want)
		})
	}
}

func TestMB44Profile(t *testing.T) {
	_, _, p := rsFixture(t, fixture.RSVuln{})
	expect(t, mb44, newTarget(t, p), check.Skip)
	for name, breakIt := range map[string]func(*profile.Protected){
		"no allowed name":     func(p *profile.Protected) { p.Allowed = "" },
		"same name":           func(p *profile.Protected) { p.Allowed = p.Name },
		"no read tool":        func(p *profile.Protected) { p.Read.Tool = "" },
		"write without value": func(p *profile.Protected) { p.Write.Arguments = map[string]any{"n": "{name}"} },
		"read of everything":  func(p *profile.Protected) { p.Read.Arguments = nil },
	} {
		t.Run(name, func(t *testing.T) {
			p.RS.Protected = protected()
			breakIt(p.RS.Protected)
			expect(t, mb44, newTarget(t, p), check.Error)
		})
	}
}

// A token that stops working, or a rate limit, keeps the value out as well.
func TestMB44RefusedForAnotherReason(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		_, _, p := rsFixture(t, fixture.RSVuln{FieldCleanup: "left"})
		p.RS.Protected = protected()
		tg := newTarget(t, p)
		writes := 0
		tg.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Body != nil {
				b, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(strings.NewReader(string(b)))
				if strings.Contains(string(b), "set_fields") {
					// The two controls get through.
					if writes++; writes > 2 {
						return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
					}
				}
			}
			return http.DefaultTransport.RoundTrip(r)
		})
		expect(t, mb44, tg, check.Error)
	}
}

func TestNameVariants(t *testing.T) {
	var got []string
	for _, v := range nameVariants("_data") {
		got = append(got, v.name)
	}
	if want := []string{" _data", "_data ", "_DATA", "\uff3fdata"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if n := len(nameVariants("é1")); n != 4 {
		t.Errorf("é1: got %d variants, want 4", n)
	}
}

func TestFill(t *testing.T) {
	in := map[string]any{"id": 1, "meta": []any{map[string]any{"{name}": "{value}"}}}
	got := fill(in, strings.NewReplacer("{name}", " k", "{value}", "v"))
	if want := map[string]any{"id": 1, "meta": []any{map[string]any{" k": "v"}}}; !reflect.DeepEqual(got, any(want)) {
		t.Errorf("got %v, want %v", got, want)
	}
}
