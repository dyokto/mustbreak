// Package mcp is the smallest MCP client the rs cases need: JSON-RPC over
// Streamable HTTP, with the status code of every call visible.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ProtocolVersion is the revision mustbreak speaks.
const ProtocolVersion = "2025-11-25"

type Client struct {
	HTTP      *http.Client
	URL       string
	Token     string
	sessionID string
	nextID    int
}

// Response is one JSON-RPC exchange as seen on the wire.
type Response struct {
	Status          int
	WWWAuthenticate string
	Result          json.RawMessage
	Error           *RPCError
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (r Response) String() string {
	if r.Error != nil {
		return fmt.Sprintf("HTTP %d, JSON-RPC error %d", r.Status, r.Error.Code)
	}
	return fmt.Sprintf("HTTP %d", r.Status)
}

// Call sends one request (or a notification when id is false) and reads the
// reply from either a JSON body or the first matching SSE event.
func (c *Client) Call(ctx context.Context, method string, params any, notify bool) (Response, error) {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	var id int
	if !notify {
		c.nextID++
		id = c.nextID
		msg["id"] = id
	}
	body, _ := json.Marshal(msg)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return Response{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", ProtocolVersion)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	out := Response{Status: resp.StatusCode, WWWAuthenticate: resp.Header.Get("WWW-Authenticate")}
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.sessionID = sid
	}
	if notify || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return out, nil
	}
	var payload []byte
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		payload, err = firstEvent(resp.Body, id)
	} else {
		payload, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	}
	if err != nil {
		return out, err
	}
	var rpc struct {
		Result json.RawMessage `json:"result"`
		Error  *RPCError       `json:"error"`
	}
	if err := json.Unmarshal(payload, &rpc); err != nil {
		return out, fmt.Errorf("reply is not JSON-RPC: %w", err)
	}
	out.Result, out.Error = rpc.Result, rpc.Error
	return out, nil
}

// firstEvent reads SSE until a data payload that answers id.
func firstEvent(r io.Reader, id int) ([]byte, error) {
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var data strings.Builder
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "data:"):
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		case line == "" && data.Len() > 0:
			var probe struct {
				ID json.RawMessage `json:"id"`
			}
			b := []byte(data.String())
			data.Reset()
			if json.Unmarshal(b, &probe) == nil && string(probe.ID) == fmt.Sprint(id) {
				return b, nil
			}
		}
	}
	if data.Len() > 0 {
		return []byte(data.String()), nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("event stream ended without a reply to request %d", id)
}

// Initialize runs the initialize handshake and sends notifications/initialized
// when it succeeds.
func (c *Client) Initialize(ctx context.Context) (Response, error) {
	r, err := c.Call(ctx, "initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mustbreak", "version": "0"},
	}, false)
	if err != nil || r.Status != http.StatusOK || r.Error != nil {
		return r, err
	}
	_, err = c.Call(ctx, "notifications/initialized", nil, true)
	return r, err
}
