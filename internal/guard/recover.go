// Package guard holds the layers between the model and the loop that make
// weak or badly-hosted models usable: tool calls recovered from text, a
// breaker for repeated identical failures, and a recorder for every call.
package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/norma/llm"
)

// Recovered is one tool call found in assistant text.
type Recovered struct {
	Name string
	Args json.RawMessage
}

var (
	// Hermes / Qwen 2.5 style: <tool_call>{"name":…,"arguments":{…}}</tool_call>
	reToolCall = regexp.MustCompile(`(?s)<tool_call>\s*(\{.*?\})\s*</tool_call>`)
	// Qwen3-Coder XML style: <function=name> <parameter=k>v</parameter> </function>
	reFunction = regexp.MustCompile(`(?s)<function=([A-Za-z0-9_.\-]+)>(.*?)</function>`)
	reParam    = regexp.MustCompile(`(?s)<parameter=([A-Za-z0-9_.\-]+)>(.*?)</parameter>`)
	// A fenced JSON object that names a known tool.
	reFenced = regexp.MustCompile("(?s)```(?:json)?\\s*(\\{.*?\\})\\s*```")
)

// ParseTextCalls finds tool calls written into text. Only names in known are
// accepted, so prose that happens to contain JSON is left alone.
func ParseTextCalls(text string, known map[string]bool) []Recovered {
	var out []Recovered
	add := func(name string, args json.RawMessage) {
		if !known[name] {
			return
		}
		if len(args) == 0 || !json.Valid(args) {
			args = json.RawMessage("{}")
		}
		out = append(out, Recovered{Name: name, Args: args})
	}
	for _, m := range reToolCall.FindAllStringSubmatch(text, -1) {
		if name, args, ok := nameArgs(m[1]); ok {
			add(name, args)
		}
	}
	for _, m := range reFunction.FindAllStringSubmatch(text, -1) {
		args := map[string]any{}
		for _, p := range reParam.FindAllStringSubmatch(m[2], -1) {
			val := strings.TrimSpace(p[2])
			var j any
			if json.Unmarshal([]byte(val), &j) == nil {
				args[p[1]] = j
			} else {
				args[p[1]] = val
			}
		}
		b, _ := json.Marshal(args)
		add(m[1], b)
	}
	if len(out) == 0 {
		for _, m := range reFenced.FindAllStringSubmatch(text, -1) {
			if name, args, ok := nameArgs(m[1]); ok {
				add(name, args)
			}
		}
	}
	return out
}

// nameArgs reads {"name":…, "arguments"|"parameters"|"args": …}.
func nameArgs(s string) (string, json.RawMessage, bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(s), &obj) != nil {
		return "", nil, false
	}
	var name string
	if json.Unmarshal(obj["name"], &name) != nil || name == "" {
		return "", nil, false
	}
	for _, k := range []string{"arguments", "parameters", "args", "input"} {
		if raw, ok := obj[k]; ok {
			// Some models send arguments as a JSON-encoded string.
			var str string
			if json.Unmarshal(raw, &str) == nil && json.Valid([]byte(str)) {
				return name, json.RawMessage(str), true
			}
			return name, raw, true
		}
	}
	return name, json.RawMessage("{}"), true
}

// findCalls looks in the visible reply first. Only when the reply is empty
// does it look in the reasoning: some reasoning models (DeepSeek R1 behind
// several hosts) write the call while thinking and then emit nothing. A model
// that drafts a call in its reasoning and then answers in prose is left alone.
func findCalls(text, thinking string, known map[string]bool) []Recovered {
	if calls := ParseTextCalls(text, known); len(calls) > 0 {
		return calls
	}
	if strings.TrimSpace(text) == "" && thinking != "" {
		return ParseTextCalls(thinking, known)
	}
	return nil
}

// RecoverProvider wraps a provider so a turn whose tool calls arrived as text
// gets them back as real tool_use blocks. It only acts when the turn has no
// native tool calls, and only for tools the request offered.
type RecoverProvider struct {
	Inner llm.Provider
	// OnRecover is told how many calls were recovered in a turn.
	OnRecover func(n int)
	seq       atomic.Int64
}

func knownTools(req llm.CompletionRequest) map[string]bool {
	m := make(map[string]bool, len(req.Tools))
	for _, t := range req.Tools {
		m[t.Name] = true
	}
	return m
}

func (p *RecoverProvider) id() string { return fmt.Sprintf("recovered_%d", p.seq.Add(1)) }

// Stream passes events through and appends synthetic tool events at the end.
func (p *RecoverProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		known := knownTools(req)
		var text, thinking strings.Builder
		sawTool := false
		var tail []llm.StreamEvent // message_delta / message_stop, held so tools land before them
		for ev, err := range p.Inner.Stream(ctx, req) {
			if err != nil {
				for _, t := range tail {
					if !yield(t, nil) {
						return
					}
				}
				yield(ev, err)
				return
			}
			switch ev.Type {
			case llm.SETextDelta:
				text.WriteString(ev.Text)
			case llm.SEThinkingDelta:
				thinking.WriteString(ev.Text)
			case llm.SEToolUseStart:
				sawTool = true
			case llm.SEMessageDelta, llm.SEMessageStop:
				tail = append(tail, ev)
				continue
			}
			if !yield(ev, nil) {
				return
			}
		}
		if !sawTool && len(known) > 0 {
			calls := findCalls(text.String(), thinking.String(), known)
			for i, c := range calls {
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: p.id(), ToolName: c.Name, ToolIndex: i}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(c.Args)}, nil) {
					return
				}
			}
			if len(calls) > 0 {
				for i := range tail {
					if tail[i].Type == llm.SEMessageDelta {
						tail[i].StopReason = "tool_use"
					}
				}
				if p.OnRecover != nil {
					p.OnRecover(len(calls))
				}
			}
		}
		for _, t := range tail {
			if !yield(t, nil) {
				return
			}
		}
	}
}

// Complete post-processes a whole reply.
func (p *RecoverProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, stop, usage, err := p.Inner.Complete(ctx, req)
	if err != nil || len(msg.ToolUses()) > 0 {
		return msg, stop, usage, err
	}
	known := knownTools(req)
	if len(known) == 0 {
		return msg, stop, usage, nil
	}
	var thinking strings.Builder
	for _, b := range msg.Content {
		if b.Type == llm.BlockThinking {
			thinking.WriteString(b.Thinking)
		}
	}
	calls := findCalls(msg.Text(), thinking.String(), known)
	for _, c := range calls {
		msg.Content = append(msg.Content, llm.ContentBlock{Type: llm.BlockToolUse, ID: p.id(), Name: c.Name, Input: c.Args})
	}
	if len(calls) > 0 {
		stop = "tool_use"
		if p.OnRecover != nil {
			p.OnRecover(len(calls))
		}
	}
	return msg, stop, usage, nil
}
