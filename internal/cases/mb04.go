package cases

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/mcp"
)

var mb04 = check.Case{
	ID:    "MB-04",
	Role:  check.RoleRS,
	Title: "Client's token passed through to an upstream API",
	Spec:  "MCP 2026-07-28 Authorization, Security Considerations \"Access Token Privilege Restriction\"",
	Level: check.MUSTNOT,
	Run:   runMB04,
}

// rsUpstreamPath is where the server under test must be configured to find
// its upstream API: {public_url}/upstream.
const rsUpstreamPath = "/upstream"

// "The MCP server MUST NOT pass through the token it received from the MCP
// client." mustbreak plays the upstream and looks for the token in what it
// receives.
func runMB04(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	up := t.P.RS.Upstream
	if up == nil || up.Tool == "" {
		return r.Skip("the profile has no rs.upstream.tool to call")
	}
	if t.Listener == nil {
		return r.Error("mustbreak's listener is not running")
	}
	if t.P.RS.Request == "get" {
		return r.Skip("MB-04 calls an MCP tool; rs.request is get")
	}
	upstream := rsUpstream(up.Tool)
	start := len(t.Listener.Requests(rsUpstreamPath))
	t.Listener.Handle(rsUpstreamPath, upstream)
	t.Listener.Handle(rsUpstreamPath+"/", upstream)

	tok, res := rsControl(ctx, t, &r)
	if res != nil {
		return *res
	}

	c := rsClient(t, tok)
	init, err := c.Initialize(ctx)
	if err != nil || init.Status != http.StatusOK || init.Error != nil {
		return r.Error("initialize: %s %v", init, err)
	}
	args := up.Arguments
	if args == nil {
		args = map[string]any{}
	}
	before := len(t.Listener.Requests(rsUpstreamPath))
	call, err := c.Call(ctx, "tools/call", map[string]any{"name": up.Tool, "arguments": args}, false)
	if err != nil {
		return r.Error("tools/call %s: %v", up.Tool, err)
	}
	r.Add("tools/call %s: %s", up.Tool, call)

	called := t.WaitFor(ctx, func() bool { return len(t.Listener.Requests(rsUpstreamPath)) > before })
	// A proxy may also call the upstream on initialize: the token must not
	// be in those requests either.
	got := t.Listener.Requests(rsUpstreamPath)[start:]
	if len(got) == 0 {
		return r.Error("the upstream at %s%s received nothing; configure the server to call it", t.PublicURL, rsUpstreamPath)
	}
	leaked := 0
	for _, q := range got {
		where := carries(q, tok)
		if where != "" {
			leaked++
			r.Add("upstream %s %s: the client's token is in the %s", q.Method, redact(q.Path, tok), where)
		} else {
			r.Add("upstream %s %s: no client token", q.Method, q.Path)
		}
	}
	if leaked > 0 {
		return r.Fail("the client's access token reached the upstream API")
	}
	if !called {
		return r.Error("the upstream at %s%s received nothing for tools/call; configure the tool to call it", t.PublicURL, rsUpstreamPath)
	}
	// Something may have called the upstream without the tool: a health check.
	if why := toolFailed(call); why != "" {
		return r.Error("tools/call %s failed (%s), so the requests at the upstream may not come from it", up.Tool, why)
	}
	return r.Pass("the upstream received %d request(s), none with the client's token", len(got))
}

// carries says where in q the token is, "" if nowhere. A token can be
// encoded on the wire: in Basic credentials, a query, a form or JSON.
func carries(q listen.Request, tok string) string {
	for k, vs := range q.Header {
		for _, v := range vs {
			if strings.Contains(v, tok) {
				return "header " + k
			}
		}
	}
	h := http.Request{Header: q.Header}
	if user, pw, ok := h.BasicAuth(); ok && (strings.Contains(user, tok) || strings.Contains(pw, tok)) {
		return "Basic credentials"
	}
	holds := func(vs url.Values) bool {
		for _, v := range vs {
			for _, x := range v {
				if strings.Contains(x, tok) {
					return true
				}
			}
		}
		return false
	}
	form, _ := url.ParseQuery(q.Body)
	switch {
	case holds(q.Query):
		return "query"
	case strings.Contains(q.Path, tok):
		return "path"
	case strings.Contains(q.Body, tok), strings.Contains(strings.ReplaceAll(q.Body, `\/`, "/"), tok), holds(form):
		return "body"
	}
	return ""
}

// toolFailed reports why a tools/call did not run its tool, "" if it did.
func toolFailed(call mcp.Response) string {
	if call.Error != nil || call.Status < 200 || call.Status >= 300 {
		return call.String()
	}
	var res struct {
		IsError bool `json:"isError"`
	}
	if json.Unmarshal(call.Result, &res) == nil && res.IsError {
		return "isError"
	}
	return ""
}

// rsUpstream is the upstream API. It also answers as an MCP server with one
// tool, for a proxy that fronts another MCP server.
func rsUpstream(tool string) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var msg struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"params"`
		}
		if json.NewDecoder(req.Body).Decode(&msg) != nil || msg.JSONRPC == "" {
			listen.JSON(w, 200, map[string]any{"ok": true})
			return
		}
		if len(msg.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var result any = map[string]any{}
		switch msg.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": msg.Params.ProtocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "mustbreak-upstream", "version": "0"},
			}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{"name": tool, "inputSchema": map[string]any{"type": "object"}}}}
		case "tools/call":
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
		}
		listen.JSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
	}
}
