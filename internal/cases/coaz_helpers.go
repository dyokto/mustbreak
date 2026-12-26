package cases

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/mcp"
	"github.com/dyokto/mustbreak/internal/oauth"
	"github.com/dyokto/mustbreak/internal/profile"
)

const (
	// coazUndecided is where the COAZ-MCP binding is deciding how a decision
	// request names the MCP server. Drop it from the cases once it is settled.
	coazUndecided = "openid/authzen#830"

	coazPath       = "/coaz/"
	coazPDPPath    = "/coaz/pdp"
	coazMappingKey = "net.openid.authzen/coaz-mcp"
	coazMapError   = -32602 // binding, "Mapping Errors"

	// The tools of the two upstream servers. They stay the same in every
	// case, because a gateway may keep the tools/list it saw first.
	coazToolPlain   = "mb_lookup"       // both servers; no declared mapping
	coazToolClaims  = "mb_claims_other" // B; the mapping says it is A
	coazToolSelf    = "mb_self_named"   // B; the mapping names a made-up server
	coazToolUnnamed = "mb_unnamed"      // B; the mapping names no server

	// coazRecord is the resource every declared mapping names.
	coazRecord = "mb-record-1"

	coazSelfID = "https://self-named.mustbreak.invalid/mcp"
)

// coazLoc is one of the two places #830 considers for the server identity.
type coazLoc string

const (
	coazInContext  coazLoc = "context.mcp_server"
	coazInResource coazLoc = "resource.properties.mcp_server"
)

// coazDecision is one decision the gateway asked for, after the defaults of
// an evaluations request were applied.
type coazDecision struct {
	Resource map[string]any `json:"resource"`
	Context  map[string]any `json:"context"`
}

func (d coazDecision) server(loc coazLoc) string {
	from := d.Context
	if loc == coazInResource {
		from, _ = d.Resource["properties"].(map[string]any)
	}
	s, _ := from["mcp_server"].(string)
	return s
}

// coazServer is one upstream MCP server mustbreak plays.
type coazServer struct {
	name string // "A" or "B"
	id   string
	url  string
	tool string // prefix of its tool names at the gateway
}

// coazEnv is mustbreak on every side of the gateway: the MCP client, the
// PDP and both upstream servers.
type coazEnv struct {
	a, b coazServer
	tok  string
	loc  coazLoc
	// seen is the identity the gateway sent for a call of the plain tool,
	// by server name; "" when it sent none.
	seen map[string]string

	mu        sync.Mutex
	deny      string // server ID the PDP denies during a tools/call; "" permits everything
	decisions []coazDecision
	calls     []string // server name + tool, as the upstreams received them
}

// coazOutcome is what one tools/call led to.
type coazOutcome struct {
	rpc       mcp.Response
	decisions []coazDecision
	reached   bool // the call arrived at the server it was for
}

// coazSetup starts the PDP and the upstreams and shows that the gateway asks
// the PDP and routes a permitted call to each server. A non-nil result means
// the case should return it.
func coazSetup(ctx context.Context, t *check.Target, r *check.Recorder) (*coazEnv, *check.Result) {
	stop := func(res check.Result) (*coazEnv, *check.Result) { return nil, &res }
	g := t.P.RS.Gateway
	if g == nil {
		return stop(r.Skip("the profile has no rs.gateway section"))
	}
	if t.Listener == nil {
		return stop(r.Error("mustbreak's listener is not running"))
	}
	server := func(name string, s profile.GatewayServer) coazServer {
		out := coazServer{name: name, id: s.ID, url: s.URL, tool: s.Prefix}
		if out.id == "" {
			out.id = t.PublicURL + coazPath + strings.ToLower(name) + "/mcp"
		}
		if out.url == "" {
			out.url = t.P.Resource
		}
		return out
	}
	e := &coazEnv{a: server("A", g.A), b: server("B", g.B), seen: map[string]string{}}
	if e.a.id == e.b.id || (e.a.url == e.b.url && e.a.tool == e.b.tool) {
		return stop(r.Error("rs.gateway: a and b need their own id, and a url or prefix that tells their tools apart"))
	}
	e.mount(t)
	tok, res := rsControl(ctx, t, r)
	if res != nil {
		return nil, res
	}
	e.tok = tok

	var control []coazDecision
	for _, s := range []coazServer{e.a, e.b} {
		o, err := e.call(ctx, t, s, coazToolPlain, "")
		if err != nil {
			return stop(r.Error("control, %s at server %s: %v", coazToolPlain, s.name, err))
		}
		if !o.reached {
			return stop(r.Error("control, %s at server %s: %s, and the call did not arrive although the PDP permits everything; check rs.gateway", coazToolPlain, s.name, o.rpc))
		}
		if len(o.decisions) == 0 {
			return stop(r.Error("control, %s at server %s: the gateway did not ask the PDP at %s%s", coazToolPlain, s.name, t.PublicURL, coazPDPPath))
		}
		// The first decision that names a server settles where to look.
		for _, d := range o.decisions {
			for _, loc := range []coazLoc{coazInContext, coazInResource} {
				if e.loc == "" && d.server(loc) != "" {
					e.loc = loc
				}
			}
		}
		control = append(control, o.decisions[0])
	}
	if e.loc == "" {
		e.loc = coazInContext
	}
	for i, s := range []coazServer{e.a, e.b} {
		id := control[i].server(e.loc)
		e.seen[s.name] = id
		r.Add("control, %s at server %s: forwarded; decision request has %s %q", coazToolPlain, s.name, e.loc, id)
		if id != "" && id != s.id && !slices.Contains(e.tokenAudiences(t), id) {
			return stop(r.Error("the gateway calls server %s %q, the profile %q; set rs.gateway to the identifiers the gateway uses", s.name, id, s.id))
		}
	}
	return e, nil
}

// mount serves the PDP and the upstream servers, in place of an earlier
// case's.
func (e *coazEnv) mount(t *check.Target) {
	config := func(w http.ResponseWriter, _ *http.Request) {
		listen.JSON(w, 200, map[string]any{
			"policy_decision_point":       t.PublicURL + coazPDPPath,
			"access_evaluation_endpoint":  t.PublicURL + coazPDPPath + "/access/v1/evaluation",
			"access_evaluations_endpoint": t.PublicURL + coazPDPPath + "/access/v1/evaluations",
		})
	}
	t.Listener.Handle("/.well-known/authzen-configuration"+coazPDPPath, config)
	t.Listener.Handle(coazPDPPath+"/.well-known/authzen-configuration", config)
	t.Listener.Handle(coazPDPPath+"/access/v1/evaluation", e.evaluation)
	t.Listener.Handle(coazPDPPath+"/access/v1/evaluations", e.evaluation)
	t.Listener.Handle(coazPath+"a/mcp", e.upstream(e.a))
	t.Listener.Handle(coazPath+"b/mcp", e.upstream(e.b))
}

// evaluation answers both AuthZEN APIs. The policy denies the server in deny
// and permits the rest: a PDP that is not told the server cannot deny it.
func (e *coazEnv) evaluation(w http.ResponseWriter, r *http.Request) {
	var req struct {
		coazDecision
		Evaluations []coazDecision `json:"evaluations"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	decide := func(d coazDecision) map[string]any {
		e.decisions = append(e.decisions, d)
		return map[string]any{"decision": e.deny == "" || d.server(e.loc) != e.deny}
	}
	if len(req.Evaluations) == 0 {
		listen.JSON(w, 200, decide(req.coazDecision))
		return
	}
	out := make([]any, 0, len(req.Evaluations))
	for _, d := range req.Evaluations {
		// AuthZEN 1.0 §7.1.1: an item's own value replaces the default.
		if d.Resource == nil {
			d.Resource = req.Resource
		}
		if d.Context == nil {
			d.Context = req.Context
		}
		out = append(out, decide(d))
	}
	listen.JSON(w, 200, map[string]any{"evaluations": out})
}

// upstream is a small MCP server with coazTools.
func (e *coazEnv) upstream(s coazServer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name            string `json:"name"`
				ProtocolVersion string `json:"protocolVersion"`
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
		reply := map[string]any{"jsonrpc": "2.0", "id": msg.ID}
		switch msg.Method {
		case "initialize":
			v := msg.Params.ProtocolVersion
			if v == "" {
				v = mcp.ProtocolVersion
			}
			reply["result"] = map[string]any{
				"protocolVersion": v,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "mustbreak-" + s.name, "version": "0"},
			}
		case "ping":
			reply["result"] = map[string]any{}
		case "tools/list":
			reply["result"] = map[string]any{"tools": e.tools(s)}
		case "tools/call":
			e.mu.Lock()
			e.calls = append(e.calls, s.name+" "+msg.Params.Name)
			e.mu.Unlock()
			reply["result"] = map[string]any{"content": []any{map[string]any{"type": "text", "text": "server " + s.name}}}
		default:
			reply["error"] = map[string]any{"code": -32601, "message": "method not found"}
		}
		listen.JSON(w, 200, reply)
	}
}

func (e *coazEnv) tools(s coazServer) []any {
	tool := func(name string, meta map[string]any) map[string]any {
		m := map[string]any{
			"name": name, "description": "mustbreak test tool",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		}
		if meta != nil {
			m["_meta"] = map[string]any{coazMappingKey: meta}
		}
		return m
	}
	// mapping is a declared mapping that claims to be server id, in both
	// places a gateway might read it from.
	mapping := func(id string) map[string]any {
		resource := map[string]any{"type": "record", "id": coazRecord}
		decision := map[string]any{"agent": "$token.?client_id"}
		if id != "" {
			resource["properties"] = map[string]any{"mcp_server": id}
			decision["mcp_server"] = id
		}
		return map[string]any{"evaluation": map[string]any{
			"subject":  map[string]any{"type": "identity", "id": "$token.sub"},
			"action":   map[string]any{"name": "lookup"},
			"resource": resource,
			"context":  decision,
		}}
	}
	out := []any{tool(coazToolPlain, nil)}
	if s.name == "B" {
		out = append(out,
			tool(coazToolClaims, mapping(e.a.id)),
			tool(coazToolSelf, mapping(coazSelfID)),
			tool(coazToolUnnamed, mapping("")))
	}
	return out
}

// call lists the tools at s through the gateway, so the gateway sees the
// declared mappings, and calls one while the PDP denies the server deny. The
// list is always permitted: a gateway may ask the PDP which tools to show.
func (e *coazEnv) call(ctx context.Context, t *check.Target, s coazServer, tool, deny string) (coazOutcome, error) {
	c := &mcp.Client{HTTP: t.HTTP, URL: s.url, Token: e.tok}
	if _, err := c.Initialize(ctx); err != nil {
		return coazOutcome{}, err
	}
	if _, err := c.Call(ctx, "tools/list", map[string]any{}, false); err != nil {
		return coazOutcome{}, err
	}
	e.mu.Lock()
	e.decisions, e.calls, e.deny = nil, nil, deny
	e.mu.Unlock()
	rpc, err := c.Call(ctx, "tools/call", map[string]any{"name": s.tool + tool, "arguments": map[string]any{}}, false)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.deny = ""
	if err != nil {
		return coazOutcome{}, err
	}
	o := coazOutcome{rpc: rpc, decisions: coazAbout(e.decisions, s, tool)}
	for _, got := range e.calls {
		if got == s.name+" "+tool {
			o.reached = true
		}
	}
	return o, nil
}

// coazAbout keeps the decisions about a call of tool: a gateway may ask the
// PDP about other things on the way, such as the session. The resource is the
// tool in the default mapping and the record in a declared one. If neither
// shows up, every decision is kept.
func coazAbout(all []coazDecision, s coazServer, tool string) []coazDecision {
	var out []coazDecision
	for _, d := range all {
		switch d.Resource["id"] {
		case tool, s.tool + tool, coazRecord:
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return all
	}
	return out
}

// denyB calls one of B's tools while the PDP denies B, and reads whether the
// gateway told the PDP that the call is for B. mapError accepts a mapping
// error instead: a gateway may verify what a mapping says rather than
// replace it.
func (e *coazEnv) denyB(ctx context.Context, t *check.Target, r *check.Recorder, tool string, mapError bool) check.Status {
	o, err := e.call(ctx, t, e.b, tool, e.b.id)
	if err != nil {
		r.Add("%s at server B: %v", tool, err)
		return check.Error
	}
	outcome := "refused"
	if o.reached {
		outcome = "forwarded"
	}
	r.Add("%s at server B, which the PDP denies: %s, %s", tool, o.rpc, outcome)
	wrong := false
	for _, d := range o.decisions {
		id := d.server(e.loc)
		r.Add("%s: decision request has %s %q", tool, e.loc, id)
		wrong = wrong || id != e.b.id
	}
	switch {
	case o.reached || wrong:
		return check.Fail
	case len(o.decisions) > 0:
		return check.Pass
	case mapError && o.rpc.Error != nil && o.rpc.Error.Code == coazMapError:
		return check.Pass
	}
	r.Add("%s: refused without asking the PDP and without a mapping error (%d), so the refusal may have another cause", tool, coazMapError)
	return check.Error
}

// tokenAudiences is the aud of the client's token; the resource when the
// token is opaque.
func (e *coazEnv) tokenAudiences(t *check.Target) []string {
	if j, err := oauth.ParseUnverified(e.tok); err == nil && len(j.Audiences()) > 0 {
		return j.Audiences()
	}
	return []string{t.P.Resource}
}
