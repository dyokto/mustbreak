package fixture

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/oauth"
)

// GatewayVuln switches off one part of telling the PDP which server a call
// is for.
type GatewayVuln struct {
	NoServer      bool // MB-29: mcp_server is never added
	ServerFromAud bool // MB-31: mcp_server is the token's aud
	TrustMapping  bool // MB-30, MB-32: a declared mcp_server is kept
	KnownServers  bool // MB-30: a declared mcp_server is kept if it is any configured server
	NoFill        bool // MB-32: a declared mapping without mcp_server is sent as it is
	IgnoreDenial  bool // the call is forwarded whatever the PDP says
}

// GatewayConfig is how the gateway is set up, not a weakness.
type GatewayConfig struct {
	// Verify answers a wrong mcp_server in a declared mapping with a mapping
	// error instead of replacing it.
	Verify bool
	// InResource sends mcp_server in resource.properties, not in context.
	InResource bool
	// NoPDP forwards every call without a decision.
	NoPDP bool
	// RefuseDeclared refuses tools with a declared mapping with an error that
	// is not a mapping error.
	RefuseDeclared bool
	// AsksMore also asks the PDP about the session before each call, without
	// naming a server.
	AsksMore bool
	// FilterList leaves out of tools/list what the PDP does not permit, and
	// refuses a call of a tool it did not list.
	FilterList bool
}

// GatewayUpstream is one MCP server behind the gateway.
type GatewayUpstream struct{ Prefix, ID, URL string }

// Gateway is an MCP gateway that aggregates Upstreams behind one URL and
// asks the PDP before each tools/call, as COAZ-MCP describes. It knows only
// the expressions mustbreak's mappings use. Tokens are checked by an RS.
type Gateway struct {
	Server    *httptest.Server
	RS        *RS
	PDP       string // base URL
	Upstreams []GatewayUpstream
	Vuln      GatewayVuln
	Config    GatewayConfig
	listed    sync.Map // tool names in the last tools/list
}

func NewGateway(as *TokenAS, v GatewayVuln) *Gateway {
	g := &Gateway{RS: NewRS(as, RSVuln{}), Vuln: v}
	g.Server = httptest.NewServer(http.HandlerFunc(g.serve))
	g.RS.Config.Audience = g.Resource()
	return g
}

func (g *Gateway) Resource() string { return g.Server.URL + "/mcp" }
func (g *Gateway) Close()           { g.Server.Close(); g.RS.Close() }

func (g *Gateway) serve(w http.ResponseWriter, r *http.Request) {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !g.RS.valid(tok) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if json.NewDecoder(r.Body).Decode(&msg) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if len(msg.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	fail := func(code int, text string) {
		listen.JSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "error": map[string]any{"code": code, "message": text}})
	}
	var result any = map[string]any{}
	switch msg.Method {
	case "initialize":
		result = map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "gateway", "version": "0"},
		}
	case "tools/list":
		var all []any
		for _, up := range g.Upstreams {
			for name, tool := range g.tools(up) {
				if g.Config.FilterList {
					var d struct {
						Decision bool `json:"decision"`
					}
					post(g.PDP+"/access/v1/evaluation", map[string]any{"context": map[string]any{"mcp_server": up.ID}}, &d)
					g.listed.Store(up.Prefix+name, d.Decision)
					if !d.Decision {
						continue
					}
				}
				tool["name"] = up.Prefix + name
				all = append(all, tool)
			}
		}
		result = map[string]any{"tools": all}
	case "tools/call":
		var up GatewayUpstream
		var tool map[string]any
		var name string
		for _, u := range g.Upstreams {
			if rest, ok := strings.CutPrefix(msg.Params.Name, u.Prefix); ok {
				up, name, tool = u, rest, g.tools(u)[rest]
			}
		}
		if ok, _ := g.listed.Load(msg.Params.Name); tool == nil || g.Config.FilterList && ok != true {
			fail(-32000, "unknown tool")
			return
		}
		if !g.Config.NoPDP {
			req, code := g.request(tok, up, name, tool)
			if code != 0 {
				fail(code, "refused before the decision")
				return
			}
			var d struct {
				Decision bool `json:"decision"`
			}
			if g.Config.AsksMore {
				post(g.PDP+"/access/v1/evaluation", map[string]any{"resource": map[string]any{"type": "session", "id": "s-1"}}, &d)
			}
			if !post(g.PDP+"/access/v1/evaluation", req, &d) {
				fail(-32603, "PDP unavailable")
				return
			}
			if !d.Decision && !g.Vuln.IgnoreDenial {
				fail(-32001, "denied")
				return
			}
		}
		result = rpc(up.URL, "tools/call", map[string]any{"name": name, "arguments": map[string]any{}})
	}
	listen.JSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
}

// request builds the Access Evaluation request for a call, or returns the
// JSON-RPC error code to answer with.
func (g *Gateway) request(tok string, up GatewayUpstream, name string, tool map[string]any) (map[string]any, int) {
	j, _ := oauth.ParseUnverified(tok)
	req := map[string]any{
		"subject":  map[string]any{"type": "identity", "id": "$token.sub"},
		"action":   map[string]any{"name": "tools/call"},
		"resource": map[string]any{"type": "tool", "id": name},
		"context":  map[string]any{"agent": "$token.?client_id"},
	}
	meta, _ := tool["_meta"].(map[string]any)
	mapping, declared := meta["net.openid.authzen/coaz-mcp"].(map[string]any)
	if declared {
		if g.Config.RefuseDeclared {
			return nil, -32000
		}
		req = mapping["evaluation"].(map[string]any)
	}
	req["subject"].(map[string]any)["id"] = j.Claims["sub"]
	at := req["context"].(map[string]any)
	at["agent"] = j.Claims["client_id"]
	if g.Config.InResource {
		res := req["resource"].(map[string]any)
		p, ok := res["properties"].(map[string]any)
		if !ok {
			p = map[string]any{}
			res["properties"] = p
		}
		at = p
	}

	said, _ := at["mcp_server"].(string)
	known := false
	for _, u := range g.Upstreams {
		known = known || u.ID == said
	}
	switch {
	case said != "" && (g.Vuln.TrustMapping || g.Vuln.NoServer || g.Vuln.KnownServers && known):
	case said != "" && said != up.ID && g.Config.Verify:
		return nil, -32602
	case g.Vuln.NoServer, said == "" && declared && g.Vuln.NoFill:
	case g.Vuln.ServerFromAud:
		at["mcp_server"] = j.Claims["aud"]
	default:
		at["mcp_server"] = up.ID
	}
	return req, 0
}

func (g *Gateway) tools(up GatewayUpstream) map[string]map[string]any {
	res, _ := rpc(up.URL, "tools/list", map[string]any{}).(map[string]any)
	list, _ := res["tools"].([]any)
	out := map[string]map[string]any{}
	for _, raw := range list {
		if tool, ok := raw.(map[string]any); ok {
			name, _ := tool["name"].(string)
			out[name] = tool
		}
	}
	return out
}

func rpc(u, method string, params any) any {
	var out struct {
		Result any `json:"result"`
	}
	post(u, map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, &out)
	return out.Result
}

func post(u string, in, out any) bool {
	b, _ := json.Marshal(in)
	resp, err := http.Post(u, "application/json", bytes.NewReader(b))
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	rb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode == http.StatusOK && json.Unmarshal(rb, out) == nil
}
