package mcpclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/tool"
)

// fakeServer speaks Streamable HTTP: it issues a session id on initialize,
// answers tools/list as JSON and tools/call as an SSE stream (with a progress
// notification before the response), and can forget sessions to simulate a
// Ghidra restart.
type fakeServer struct {
	sessions   atomic.Int64
	current    atomic.Value // string
	lastArgs   atomic.Value // string
	initCalls  atomic.Int64
	asyncPolls atomic.Int64
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Method == "initialize" {
		f.initCalls.Add(1)
		sid := fmt.Sprintf("s%d", f.sessions.Add(1))
		f.current.Store(sid)
		w.Header().Set("Mcp-Session-Id", sid)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fake"}}}`, req.ID)
		return
	}
	if cur, _ := f.current.Load().(string); r.Header.Get("Mcp-Session-Id") != cur {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	switch req.Method {
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		var p struct {
			Cursor string `json:"cursor"`
		}
		_ = json.Unmarshal(req.Params, &p)
		w.Header().Set("Content-Type", "application/json")
		if p.Cursor == "" {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"get_pseudocode","description":"decompile","inputSchema":{"type":"object","properties":{"address":{"type":"string"},"max_lines":{"type":"integer"}},"required":["address"]},"annotations":{"readOnlyHint":true}}],"nextCursor":"p2"}}`, req.ID)
		} else {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"set_comment","inputSchema":{"type":"object"}}]}}`, req.ID)
		}
	case "tools/call":
		var cp struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &cp)
		if cp.Name == "decompile_async" || cp.Name == "get_task_status" {
			f.asyncPolls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			text := "Task submitted for async execution.\n\nTask ID: 1403b97d-31bc-4149-bf80-87f8794e2aeb\nTool: decompile_async\nStatus: PENDING"
			if cp.Name == "get_task_status" {
				text = "Task ID: 1403b97d-31bc-4149-bf80-87f8794e2aeb\nStatus: RUNNING"
				if f.asyncPolls.Load() >= 3 {
					text = "Decompiled function entry:\nvoid entry(void) { FUN_1400021b4(); }"
				}
			}
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(req.ID), "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}})
			w.Write(b)
			return
		}
		f.lastArgs.Store(string(req.Params))
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"int main(void) {\\n  return 0;\\n}\"}]}}\n\n", req.ID)
	}
}

func TestClientAgainstStreamableHTTP(t *testing.T) {
	f := &fakeServer{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := New("ghidra", srv.URL+"/mcp", nil)
	ctx := context.Background()

	ts, err := c.ListTools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 2 || ts[0].Name != "get_pseudocode" || !ts[0].ReadOnly() || ts[1].ReadOnly() {
		t.Fatalf("pagination/annotations wrong: %+v", ts)
	}

	wrapped := Wrap(c, ts[0])
	if wrapped.Name() != "mcp__ghidra__get_pseudocode" || !wrapped.IsReadOnly(nil) {
		t.Fatalf("wrap: %s", wrapped.Name())
	}
	// Address sent as a decimal number and max_lines as a string: both repaired.
	res, err := wrapped.Call(ctx, json.RawMessage(`{"address":4198400,"max_lines":"40"}`), &tool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("call: %v %+v", err, res)
	}
	if !strings.Contains(res.Content[0].Text, "return 0;") || !strings.Contains(res.Content[0].Text, "address converted") {
		t.Fatalf("result: %q", res.Content[0].Text)
	}
	if args, _ := f.lastArgs.Load().(string); !strings.Contains(args, `"address":"0x401000"`) || !strings.Contains(args, `"max_lines":40`) {
		t.Fatalf("server got %s", args)
	}

	// Server restart: the session is forgotten; the client re-initializes once.
	f.current.Store("gone")
	if _, err := c.CallTool(ctx, "get_pseudocode", map[string]any{"address": "0x1"}); err != nil {
		t.Fatalf("after restart: %v", err)
	}
	if f.initCalls.Load() != 2 {
		t.Fatalf("expected re-initialize, init calls = %d", f.initCalls.Load())
	}
}

// GhidrAssistMCP answers slow tools with a task receipt; the wrapper must
// poll get_task_status and hand the model the finished result.
func TestAsyncTaskIsAwaited(t *testing.T) {
	f := &fakeServer{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := New("ghidra", srv.URL+"/mcp", nil)
	w := Wrap(c, RemoteTool{Name: "decompile_async", InputSchema: map[string]any{"type": "object"}})
	res, err := w.Call(context.Background(), json.RawMessage(`{}`), &tool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	if got := res.Content[0].Text; !strings.Contains(got, "void entry(void)") || strings.Contains(got, "PENDING") {
		t.Fatalf("model would see %q", got)
	}
	if f.asyncPolls.Load() != 3 { // submit, RUNNING, done
		t.Fatalf("polls = %d", f.asyncPolls.Load())
	}
}

func TestRepair(t *testing.T) {
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"function": map[string]any{"type": "string"},
		"address":  map[string]any{"type": "string"},
		"name":     map[string]any{"type": "string"},
		"count":    map[string]any{"type": "integer"},
		"force":    map[string]any{"type": "boolean"},
	}}
	cases := map[string]string{
		"```json\n{\"address\":\"0x10\"}\n```": `{"address":"0x10"}`,
		`"{\"count\":\"0x10\"}"`:               `{"count":16}`,
		`{"name":5,"force":"true"}`:            `{"force":true,"name":"5"}`,
		`{"address":16}`:                       `{"address":"0x10"}`,
		`{"function":4198400}`:                 `{"function":"0x401000"}`,
		``:                                     `{}`,
	}
	for in, want := range cases {
		got, _, err := Repair(schema, json.RawMessage(in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if b, _ := json.Marshal(got); string(b) != want {
			t.Fatalf("%q: got %s want %s", in, b, want)
		}
	}
	if _, _, err := Repair(schema, json.RawMessage(`{"address":`)); err == nil {
		t.Fatal("truncated JSON should be an error")
	}
}
