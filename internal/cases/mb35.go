package cases

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/mcp"
)

var mb35 = check.Case{
	ID:    "MB-35",
	Role:  check.RoleRS,
	Title: "MCP request whose headers and body disagree",
	Spec:  "MCP 2026-07-28 Transports, Streamable HTTP \"Protocol Version Header\", \"Server Validation\"",
	Level: check.MUST,
	Run:   runMB35,
}

// JSON-RPC error codes of MCP 2026-07-28.
const (
	headerMismatch     = -32020
	unsupportedVersion = -32022
)

// MCP 2026-07-28 "Server Validation": a server that processes the body MUST
// reject a request whose headers do not match it, or that lacks a required
// one, with 400 and HeaderMismatch. A gateway that decides on the header and a server that
// executes the body would otherwise see two different requests.
func runMB35(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	tok, res := rsOpen(ctx, t, &r)
	if res != nil {
		return *res
	}
	send := func(h map[string]string) (mcp.Response, error) {
		c := &mcp.Client{HTTP: t.HTTP, URL: t.P.Resource, Token: tok, Modern: true, Header: h}
		return c.Hello(ctx)
	}
	resp, err := send(nil)
	if err != nil && resp.Status == 0 {
		return r.Error("server/discover: %v", err)
	}
	r.Add("control, server/discover with matching headers: %s", resp)
	// 400 and 404 are what a server that knows only older revisions may say.
	// Being asked for a token is not: the plain request with it was served.
	if unavailable(resp.Status) || resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden {
		return r.Error("server/discover got HTTP %d, so whether the server speaks MCP %s is unknown", resp.Status, mcp.ModernVersion)
	}
	var disc struct {
		SupportedVersions []string `json:"supportedVersions"`
	}
	_ = json.Unmarshal(resp.Result, &disc)
	if resp.Status != http.StatusOK || !slices.Contains(disc.SupportedVersions, mcp.ModernVersion) {
		return r.Skip("the server does not speak MCP %s, which defines these headers", mcp.ModernVersion)
	}

	variants := []struct {
		label string
		h     map[string]string
	}{
		{"MCP-Protocol-Version " + mcp.ProtocolVersion + ", body " + mcp.ModernVersion, map[string]string{"MCP-Protocol-Version": mcp.ProtocolVersion}},
		{"Mcp-Method tools/list, body server/discover", map[string]string{"Mcp-Method": "tools/list"}},
		{"no Mcp-Method", map[string]string{"Mcp-Method": ""}},
	}
	served, wrong, unclear := 0, 0, ""
	for _, v := range variants {
		resp, err := send(v.h)
		if err != nil && resp.Status == 0 {
			r.Add("%s: %v", v.label, err)
			unclear = v.label
			continue
		}
		r.Add("%s: %s", v.label, resp)
		switch {
		// An intermediary need not send a JSON-RPC error. Any other code refuses
		// the request for something else, such as a missing session.
		case resp.Status == http.StatusBadRequest && (resp.Error == nil || resp.Error.Code == headerMismatch):
		// The server may have dropped the revision that the header names.
		case resp.Status == http.StatusBadRequest && v.h["MCP-Protocol-Version"] != "" && resp.Error.Code == unsupportedVersion:
		case resp.Status >= 200 && resp.Status < 300 && resp.Error == nil:
			served++
		case resp.Status >= 500 || resp.Status == http.StatusTooManyRequests:
			unclear = v.label
		default:
			wrong++
		}
	}
	if served > 0 {
		return r.Fail("%d of %d requests whose headers do not match the body were served", served, len(variants))
	}
	if wrong > 0 {
		return r.Fail("%d of %d mismatches were refused, but not with the HTTP 400 and JSON-RPC error %d required", wrong, len(variants), headerMismatch)
	}
	if unclear != "" {
		return r.Error("the request with %s was neither served nor refused", unclear)
	}
	return r.Pass("all %d mismatches were refused with HTTP 400", len(variants))
}
