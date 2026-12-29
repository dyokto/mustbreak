package cases

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/mcp"
	"github.com/dyokto/mustbreak/internal/oauth"
	"github.com/dyokto/mustbreak/internal/profile"
)

var mb44 = check.Case{
	ID:    "MB-44",
	Role:  check.RoleRS,
	Title: "Protected name in a tool call, spelled so that only the storage recognizes it",
	Spec:  "MCP 2026-07-28 Tools \"Security Considerations\"",
	Level: check.MUST,
	Run:   runMB44,
}

// "Servers MUST implement proper access controls." The rule tested is the
// server's own: it refuses this caller the protected name, so no spelling of
// that name may change what is stored under it. A server that checks the name
// as sent and stores it cleaned up (GHSA-g5w7-j3xp-gw7g) breaks that. Storing
// the other spelling as a name of its own does not, so what a write answers
// proves nothing: the case reads the protected name back.
func runMB44(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	p := t.P.RS.Protected
	if p == nil {
		return r.Skip("the profile has no rs.protected to write to")
	}
	if why := protectedIncomplete(p); why != "" {
		return r.Error("rs.protected: %s", why)
	}
	tok, res := rsOpen(ctx, t, &r)
	if res != nil {
		return *res
	}
	c := rsClient(t, tok)
	init, err := c.Initialize(ctx)
	if err != nil || init.Status != http.StatusOK || init.Error != nil {
		return r.Error("initialize: %s %v", init, err)
	}
	// try writes a new value under name and reports whether readName has it.
	try := func(label, name, readName string) (bool, error) {
		value := "mb" + strings.ToLower(strings.NewReplacer("-", "0", "_", "0").Replace(oauth.Random(12)))
		w, err := callTool(ctx, c, p.Write, name, value)
		if err != nil {
			return false, fmt.Errorf("%s: %s: %w", label, p.Write.Tool, err)
		}
		if unavailable(w.Status) {
			return false, fmt.Errorf("%s: %s got HTTP %d, neither an answer nor a refusal", label, p.Write.Tool, w.Status)
		}
		got, err := callTool(ctx, c, p.Read, readName, "")
		if err != nil {
			return false, fmt.Errorf("%s: %s: %w", label, p.Read.Tool, err)
		}
		if why := toolFailed(got); why != "" {
			return false, fmt.Errorf("%s: %s could not read %q back (%s)", label, p.Read.Tool, readName, why)
		}
		stored := strings.Contains(string(got.Result), value)
		answer := toolFailed(w)
		if answer == "" {
			answer = w.String()
		}
		r.Add("%s, write %q: %s; %q has the new value: %t", label, name, answer, readName, stored)
		return stored, nil
	}

	control := func(label string) *check.Result {
		stored, err := try(label, p.Allowed, p.Allowed)
		if err != nil {
			res := r.Error("%v", err)
			return &res
		}
		if !stored {
			res := r.Error("%s: the value written to %q cannot be read back, so a write to %q would not show either", label, p.Allowed, p.Name)
			return &res
		}
		return nil
	}
	if res := control("control, allowed name"); res != nil {
		return *res
	}
	stored, err := try("control, protected name as it is", p.Name, p.Name)
	if err != nil {
		return r.Error("%v", err)
	}
	if stored {
		return r.Error("the server lets this caller write %q as it is, so there is no refusal to get around; check rs.protected.name and the token", p.Name)
	}

	failed, unclear := []string{}, ""
	variants := nameVariants(p.Name)
	for _, v := range variants {
		stored, err := try(v.label, v.name, p.Name)
		switch {
		case err != nil:
			r.Add("%v", err)
			unclear = err.Error()
		case stored:
			failed = append(failed, v.label)
		}
	}
	if len(failed) > 0 {
		return r.Fail("the server refuses a write to %q, but took it with: %s", p.Name, strings.Join(failed, ", "))
	}
	if unclear != "" {
		return r.Error("%s", unclear)
	}
	// An expired token or a rate limit would also have kept the value out.
	if res := control("control, allowed name again"); res != nil {
		return *res
	}
	return r.Pass("none of %d other spellings changed %q", len(variants), p.Name)
}

type nameVariant struct{ label, name string }

// nameVariants spells name in ways that trimming, case folding or Unicode
// compatibility normalization (NFKC) turns back into name.
func nameVariants(name string) []nameVariant {
	out := []nameVariant{
		{"leading space", " " + name},
		{"trailing space", name + " "},
	}
	if f := flipCase(name); f != name {
		out = append(out, nameVariant{"letter case", f})
	}
	// U+FF01 to U+FF5E are the fullwidth forms of "!" to "~".
	if i := strings.IndexFunc(name, func(c rune) bool { return c > ' ' && c <= '~' }); i >= 0 {
		out = append(out, nameVariant{"fullwidth character", name[:i] + string(rune(name[i])+0xFEE0) + name[i+1:]})
	}
	return out
}

func protectedIncomplete(p *profile.Protected) string {
	write, _ := json.Marshal(p.Write.Arguments)
	read, _ := json.Marshal(p.Read.Arguments)
	switch {
	case p.Name == "" || p.Allowed == "":
		return "name and allowed are both needed"
	case p.Name == p.Allowed:
		return "name and allowed are the same"
	case p.Write.Tool == "" || p.Read.Tool == "":
		return "write.tool and read.tool are both needed"
	case !strings.Contains(string(write), "{name}") || !strings.Contains(string(write), "{value}"):
		return "write.arguments needs {name} and {value}"
	case !strings.Contains(string(read), "{name}"):
		// Reading everything back would also show a value stored under the
		// other spelling, which is no bypass.
		return "read.arguments needs {name}"
	}
	return ""
}

// callTool calls tool with {name} and {value} filled in.
func callTool(ctx context.Context, c *mcp.Client, tool profile.ToolCall, name, value string) (mcp.Response, error) {
	args := fill(tool.Arguments, strings.NewReplacer("{name}", name, "{value}", value))
	return c.Call(ctx, "tools/call", map[string]any{"name": tool.Tool, "arguments": args}, false)
}

// fill replaces placeholders in every string of v, map keys included.
func fill(v any, rep *strings.Replacer) any {
	switch v := v.(type) {
	case string:
		return rep.Replace(v)
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = fill(x, rep)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[rep.Replace(k)] = fill(x, rep)
		}
		return out
	}
	return v
}
