package cases

import (
	"context"
	"net/http"
	"strings"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/listen"
	"github.com/kanywst/mustbreak/internal/mcp"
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
	tok, res := rsControl(ctx, t, &r)
	if res != nil {
		return *res
	}
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		listen.JSON(w, 200, map[string]any{"ok": true})
	}
	t.Listener.Handle(rsUpstreamPath, upstream)
	t.Listener.Handle(rsUpstreamPath+"/", upstream)
	before := len(t.Listener.Requests(rsUpstreamPath))

	c := &mcp.Client{HTTP: t.HTTP, URL: t.P.Resource, Token: tok}
	init, err := c.Initialize(ctx)
	if err != nil || init.Status != http.StatusOK || init.Error != nil {
		return r.Error("initialize: %s %v", init, err)
	}
	args := up.Arguments
	if args == nil {
		args = map[string]any{}
	}
	call, err := c.Call(ctx, "tools/call", map[string]any{"name": up.Tool, "arguments": args}, false)
	if err != nil {
		return r.Error("tools/call %s: %v", up.Tool, err)
	}
	r.Add("tools/call %s: %s", up.Tool, call)

	var got []listen.Request
	t.WaitFor(ctx, func() bool {
		got = t.Listener.Requests(rsUpstreamPath)[before:]
		return len(got) > 0
	})
	if len(got) == 0 {
		return r.Error("the upstream at %s%s received nothing; configure the server to call it", t.PublicURL, rsUpstreamPath)
	}
	leaked := 0
	for _, q := range got {
		where := ""
		for k, vs := range q.Header {
			for _, v := range vs {
				if strings.Contains(v, tok) {
					where = "header " + k
				}
			}
		}
		if where == "" && strings.Contains(q.Body, tok) {
			where = "body"
		}
		if where == "" && strings.Contains(q.Query.Encode(), tok) {
			where = "query"
		}
		if where != "" {
			leaked++
			r.Add("upstream %s %s: the client's token is in the %s", q.Method, q.Path, where)
		} else {
			r.Add("upstream %s %s: no client token", q.Method, q.Path)
		}
	}
	if leaked > 0 {
		return r.Fail("the client's access token reached the upstream API")
	}
	return r.Pass("the upstream received %d request(s), none with the client's token", len(got))
}
