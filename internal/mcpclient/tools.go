package mcpclient

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// ToolName is the name a remote tool is exposed under.
func ToolName(server, name string) string { return "mcp__" + server + "__" + name }

// Wrap turns a remote tool into a norma tool.
//
// Inputs are repaired before validation (RawInput): weaker models send
// addresses as numbers when the schema wants strings, numbers as strings,
// or wrap the JSON in a code fence. Rejecting those outright costs a turn and
// often derails the model; fixing them is safe because the fix is
// type-directed by the server's own schema.
func Wrap(c *Client, rt RemoteTool) tool.CoreTool {
	schema := rt.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	ro := rt.ReadOnly()
	return tool.Build(tool.Spec{
		Name:        ToolName(c.Name(), rt.Name),
		Description: rt.Description,
		Schema:      schema,
		RawInput:    true,
		ReadOnly:    func(json.RawMessage) bool { return ro },
		Concurrent:  func(json.RawMessage) bool { return ro },
		// The role's allowlist is the gate: a tool that reached the model is allowed.
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			args, note, err := Repair(schema, in)
			if err != nil {
				return tool.Errorf(fmt.Sprintf("Error: invalid tool input: %v. Expected schema: %s", err, compactSchema(schema))), nil
			}
			if err := tool.ValidateInput(schema, mustJSON(args)); err != nil {
				return tool.Errorf(fmt.Sprintf("Error: invalid tool input: %v. Expected schema: %s", err, compactSchema(schema))), nil
			}
			res, err := c.CallTool(ctx, rt.Name, args)
			if err != nil {
				return tool.Errorf("Error: " + err.Error()), nil
			}
			// GhidrAssistMCP runs slow tools (decompilation) as async tasks and
			// answers with a task id. Poll it here so the model gets the result
			// instead of a "PENDING" it has to know how to chase.
			if id := asyncTaskID(res.Text); id != "" && rt.Name != "get_task_status" {
				res, err = c.awaitTask(ctx, id)
				if err != nil {
					return tool.Errorf("Error: " + err.Error()), nil
				}
			}
			text := res.Text
			if note != "" {
				text = "(note: " + note + ")\n" + text
			}
			return tool.Result{Content: []llm.ContentBlock{llm.TextBlock(tool.Capture(tc, text))}, IsError: res.IsError}, nil
		},
	})
}

var (
	reAsync   = regexp.MustCompile(`(?s)Task submitted for async execution.*?Task ID:\s*([0-9a-fA-F-]{8,})`)
	rePending = regexp.MustCompile(`(?m)^Status:\s*(PENDING|RUNNING|QUEUED|IN_PROGRESS)\b`)
	reFailed  = regexp.MustCompile(`(?m)^Status:\s*(FAILED|CANCELLED|CANCELED|ERROR)\b`)
)

// asyncTaskID returns the task id when a result is an async-task receipt.
func asyncTaskID(text string) string {
	if m := reAsync.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// awaitTask polls get_task_status until the task leaves the pending states.
func (c *Client) awaitTask(ctx context.Context, id string) (CallResult, error) {
	delay := 300 * time.Millisecond
	deadline := time.Now().Add(10 * time.Minute)
	for {
		select {
		case <-ctx.Done():
			return CallResult{}, ctx.Err()
		case <-time.After(delay):
		}
		res, err := c.CallTool(ctx, "get_task_status", map[string]any{"task_id": id})
		if err != nil {
			return CallResult{}, fmt.Errorf("polling task %s: %w", id, err)
		}
		if !rePending.MatchString(res.Text) {
			if reFailed.MatchString(res.Text) {
				res.IsError = true
			}
			return res, nil
		}
		if time.Now().After(deadline) {
			return CallResult{}, fmt.Errorf("task %s still pending after 10 minutes", id)
		}
		if delay < 2*time.Second {
			delay *= 2
		}
	}
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func compactSchema(s map[string]any) string {
	b, _ := json.Marshal(s)
	if len(b) > 1200 {
		return string(b[:1200]) + "…"
	}
	return string(b)
}

// Repair parses raw tool input and coerces top-level values to the types the
// schema declares. It returns the args, a note describing any repair (empty
// when none), or an error when the input cannot be read at all.
func Repair(schema map[string]any, raw json.RawMessage) (map[string]any, string, error) {
	s := strings.TrimSpace(string(raw))
	var notes []string
	if strings.HasPrefix(s, "```") {
		s = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(s, "```json"), "```"), "```"))
		notes = append(notes, "removed a code fence around the arguments")
	}
	if s == "" || s == "null" {
		s = "{}"
	}
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		// A JSON-encoded string holding the object ("{\"a\":1}") is common.
		var inner string
		if json.Unmarshal([]byte(s), &inner) == nil && json.Unmarshal([]byte(inner), &v) == nil {
			notes = append(notes, "arguments were a JSON string; decoded it")
		} else {
			return nil, "", fmt.Errorf("arguments are not valid JSON (%v)", err)
		}
	}
	if str, ok := v.(string); ok {
		if json.Unmarshal([]byte(str), &v) == nil {
			notes = append(notes, "arguments were a JSON string; decoded it")
		}
	}
	args, ok := v.(map[string]any)
	if !ok {
		return nil, "", fmt.Errorf("arguments must be a JSON object")
	}
	props, _ := schema["properties"].(map[string]any)
	for k, val := range args {
		ps, ok := props[k].(map[string]any)
		if !ok {
			continue
		}
		typ, _ := ps["type"].(string)
		if fixed, changed := coerce(typ, val, addressLike(k)); changed {
			args[k] = fixed
			notes = append(notes, fmt.Sprintf("%s converted to %s", k, typ))
		}
	}
	return args, strings.Join(notes, "; "), nil
}

// addressLike reports whether a parameter name holds an address.
func addressLike(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"addr", "address", "offset", "start", "end", "ea", "target", "location", "function", "func"} {
		if n == k || strings.Contains(n, "addr") || strings.HasSuffix(n, "_"+k) || strings.HasPrefix(n, k+"_") {
			return true
		}
	}
	return false
}

func coerce(typ string, v any, address bool) (any, bool) {
	switch typ {
	case "string":
		switch x := v.(type) {
		case float64:
			// Addresses arrive as decimal numbers; Ghidra wants hex strings.
			if address && x == float64(int64(x)) && x >= 0 {
				return fmt.Sprintf("0x%x", int64(x)), true
			}
			return strconv.FormatFloat(x, 'f', -1, 64), true
		case bool:
			return strconv.FormatBool(x), true
		}
	case "integer":
		if x, ok := v.(string); ok {
			x = strings.TrimSpace(x)
			if n, err := strconv.ParseInt(x, 0, 64); err == nil {
				return float64(n), true
			}
		}
	case "number":
		if x, ok := v.(string); ok {
			if f, err := strconv.ParseFloat(strings.TrimSpace(x), 64); err == nil {
				return f, true
			}
		}
	case "boolean":
		if x, ok := v.(string); ok {
			if b, err := strconv.ParseBool(strings.TrimSpace(x)); err == nil {
				return b, true
			}
		}
	case "array":
		if x, ok := v.(string); ok {
			var arr []any
			if json.Unmarshal([]byte(x), &arr) == nil {
				return arr, true
			}
		}
	}
	return v, false
}
