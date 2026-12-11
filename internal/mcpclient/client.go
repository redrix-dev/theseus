// Package mcpclient is a Streamable HTTP MCP client (the transport
// GhidrAssistMCP serves at /mcp). norma's own mcp package speaks stdio only.
//
// Written from the MCP spec rather than copied from ARTEX's mcphttp, so this
// repository is not bound by ARTEX's AGPL.
package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const protocolVersion = "2025-06-18"

// Client talks to one MCP server.
type Client struct {
	name    string
	url     string
	headers map[string]string
	http    *http.Client

	mu        sync.Mutex
	sessionID string
	inited    bool
	nextID    atomic.Int64
}

// New builds a client; it connects lazily on first use.
func New(name, url string, headers map[string]string) *Client {
	return &Client{name: name, url: url, headers: headers, http: &http.Client{Timeout: 10 * time.Minute}}
}

// Name is the server's short name.
func (c *Client) Name() string { return c.name }

// RemoteTool is one entry from tools/list.
type RemoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations struct {
		ReadOnlyHint    *bool `json:"readOnlyHint"`
		DestructiveHint *bool `json:"destructiveHint"`
	} `json:"annotations"`
}

// ReadOnly reports the server's readOnlyHint (false when absent).
func (t RemoteTool) ReadOnly() bool {
	return t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("mcp error %d: %s", e.Code, e.Message) }

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// errSessionGone means the server forgot our session (it restarted).
var errSessionGone = errors.New("mcp session expired")

func (c *Client) ensureInit(ctx context.Context) error {
	c.mu.Lock()
	done := c.inited
	c.mu.Unlock()
	if done {
		return nil
	}
	params := map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "theseus", "version": "0.1"},
	}
	if _, err := c.roundTrip(ctx, "initialize", params, true); err != nil {
		return fmt.Errorf("initialize %s: %w", c.url, err)
	}
	if _, err := c.roundTrip(ctx, "notifications/initialized", nil, false); err != nil {
		return fmt.Errorf("initialized notification: %w", err)
	}
	c.mu.Lock()
	c.inited = true
	c.mu.Unlock()
	return nil
}

// call runs one request, re-initializing once if the server dropped the session.
func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if err := c.ensureInit(ctx); err != nil {
		return nil, err
	}
	res, err := c.roundTrip(ctx, method, params, true)
	if errors.Is(err, errSessionGone) {
		c.mu.Lock()
		c.inited, c.sessionID = false, ""
		c.mu.Unlock()
		if err := c.ensureInit(ctx); err != nil {
			return nil, err
		}
		res, err = c.roundTrip(ctx, method, params, true)
	}
	return res, err
}

func (c *Client) roundTrip(ctx context.Context, method string, params any, expect bool) (json.RawMessage, error) {
	body := map[string]any{"jsonrpc": "2.0", "method": method}
	var id int64
	if expect {
		id = c.nextID.Add(1)
		body["id"] = id
	}
	if params != nil {
		body["params"] = params
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	c.mu.Lock()
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	if c.inited {
		req.Header.Set("MCP-Protocol-Version", protocolVersion)
	}
	c.mu.Unlock()
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.mu.Lock()
		c.sessionID = sid
		c.mu.Unlock()
	}
	if resp.StatusCode == http.StatusNotFound && c.sessionID != "" && method != "initialize" {
		return nil, errSessionGone
	}
	if resp.StatusCode >= 300 {
		snip, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, c.url, strings.TrimSpace(string(snip)))
	}
	if !expect {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, nil
	}
	var msg *rpcMsg
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		msg, err = readSSE(resp.Body, id)
	} else {
		msg = &rpcMsg{}
		err = json.NewDecoder(resp.Body).Decode(msg)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	if msg.Error != nil {
		return nil, msg.Error
	}
	return msg.Result, nil
}

// readSSE reads events until the response whose id matches.
func readSSE(r io.Reader, id int64) (*rpcMsg, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024*1024)
	var data strings.Builder
	flush := func() (*rpcMsg, bool) {
		defer data.Reset()
		if data.Len() == 0 {
			return nil, false
		}
		var m rpcMsg
		if json.Unmarshal([]byte(data.String()), &m) != nil {
			return nil, false
		}
		if string(m.ID) == fmt.Sprint(id) && m.Method == "" {
			return &m, true
		}
		return nil, false
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if m, ok := flush(); ok {
				return m, nil
			}
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if m, ok := flush(); ok {
		return m, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("event stream ended without a response")
}

// ListTools fetches every tool, following pagination.
func (c *Client) ListTools(ctx context.Context) ([]RemoteTool, error) {
	var out []RemoteTool
	cursor := ""
	for page := 0; page < 50; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := c.call(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var res struct {
			Tools      []RemoteTool `json:"tools"`
			NextCursor string       `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("tools/list: %w", err)
		}
		out = append(out, res.Tools...)
		if res.NextCursor == "" {
			return out, nil
		}
		cursor = res.NextCursor
	}
	return out, nil
}

// CallResult is a tools/call result flattened to text.
type CallResult struct {
	Text    string
	IsError bool
}

// CallTool invokes one tool.
func (c *Client) CallTool(ctx context.Context, name string, args any) (CallResult, error) {
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return CallResult{}, err
	}
	var res struct {
		Content []struct {
			Type     string          `json:"type"`
			Text     string          `json:"text"`
			Resource json.RawMessage `json:"resource"`
		} `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent"`
		IsError           bool            `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return CallResult{}, fmt.Errorf("tools/call %s: bad result: %w", name, err)
	}
	var b strings.Builder
	for _, blk := range res.Content {
		switch {
		case blk.Text != "":
			if b.Len() > 0 {
				b.WriteString("\n")
			}
			b.WriteString(blk.Text)
		case len(blk.Resource) > 0:
			b.Write(blk.Resource)
		}
	}
	if b.Len() == 0 && len(res.StructuredContent) > 0 && string(res.StructuredContent) != "null" {
		b.Write(res.StructuredContent)
	}
	return CallResult{Text: b.String(), IsError: res.IsError}, nil
}
