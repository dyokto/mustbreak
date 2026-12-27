package cases

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/mcp"
)

var mb34 = check.Case{
	ID:    "MB-34",
	Role:  check.RoleRS,
	Title: "MCP request from a web page on another origin",
	Spec:  "MCP 2026-07-28 Transports, Streamable HTTP \"Security & Endpoint\"",
	Level: check.MUST,
	Run:   runMB34,
}

// foreignHost is a name no server can have a reason to allow (RFC 2606 §2).
const foreignHost = "mustbreak.invalid"

// MCP Streamable HTTP: servers MUST validate the Origin header, and answer
// 403 when it is present and invalid. A server on loopback also gets the
// request DNS rebinding produces, where Host names the attacker's site too:
// comparing Origin with Host does not catch that one. Nothing names the
// status for a wrong Host, so any 4xx refuses it.
func runMB34(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	tok, res := rsOpen(ctx, t, &r)
	if res != nil {
		return *res
	}
	u, err := url.Parse(t.P.Resource)
	if err != nil {
		return r.Error("resource %q: %v", t.P.Resource, err)
	}
	send := func(origin, host string) (int, error) {
		c := rsClient(t, tok)
		c.Header, c.Host = map[string]string{"Origin": origin}, host
		resp, err := c.Hello(ctx)
		if err != nil && resp.Status == 0 {
			return 0, err
		}
		return resp.Status, nil
	}

	failed, wrong, unclear := 0, 0, 0
	origin := "https://" + foreignHost
	status, err := send(origin, "")
	if err != nil {
		return r.Error("request with Origin %s: %v", origin, err)
	}
	r.Add("Origin %s: HTTP %d", origin, status)
	switch {
	case status == http.StatusForbidden:
	case status >= 200 && status < 300:
		failed++
	case status >= 400 && status < 500 && status != http.StatusTooManyRequests:
		wrong = status
	default:
		unclear = status
	}

	if loopbackHost(u.Hostname()) {
		host := foreignHost
		if p := u.Port(); p != "" {
			host = net.JoinHostPort(foreignHost, p)
		}
		origin = u.Scheme + "://" + host
		if status, err = send(origin, host); err != nil {
			return r.Error("request with Origin %s and Host %s: %v", origin, host, err)
		}
		r.Add("Origin %s and Host %s (DNS rebinding): HTTP %d", origin, host, status)
		switch {
		case status >= 200 && status < 300:
			failed++
		case status < 400 || status >= 500 || status == http.StatusTooManyRequests:
			unclear = status
		}
	}
	if failed > 0 {
		return r.Fail("the server answered a request from a web page on another origin")
	}
	if wrong != 0 {
		rev, err := revision(ctx, t, tok)
		if err != nil {
			return r.Error("the server refused the foreign Origin with HTTP %d, and which MCP revision it speaks is unknown: %v", wrong, err)
		}
		if rev < originStatusSince {
			r.Add("the server speaks MCP %s, which names no status for this refusal", rev)
			wrong = 0
		}
	}
	if wrong != 0 {
		return r.Fail("the server refused the foreign Origin with HTTP %d; 403 is required", wrong)
	}
	if unclear != 0 {
		return r.Error("a request got HTTP %d, neither served nor refused", unclear)
	}
	return r.Pass("requests from another origin were refused")
}

// originStatusSince is the first MCP revision that says a foreign Origin gets
// HTTP 403. The ones before only say the server must validate it.
const originStatusSince = "2025-11-25"

// revision is the MCP revision the server negotiates. Revisions are dates, so
// they sort as text.
func revision(ctx context.Context, t *check.Target, tok string) (string, error) {
	if t.MCPModern {
		return mcp.ModernVersion, nil
	}
	resp, err := rsClient(t, tok).Hello(ctx)
	if err != nil {
		return "", err
	}
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(resp.Result, &res) != nil || res.ProtocolVersion == "" {
		return "", fmt.Errorf("initialize got %s without a protocolVersion", resp)
	}
	return res.ProtocolVersion, nil
}

func loopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}
