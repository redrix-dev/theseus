package guard

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestParseTextCalls(t *testing.T) {
	known := map[string]bool{"mcp__ghidra__get_pseudocode": true, "kb_record_claim": true}
	cases := []struct {
		name, text, wantName, wantArgs string
	}{
		{"hermes", `Let me look.<tool_call>{"name":"mcp__ghidra__get_pseudocode","arguments":{"address":"0x401000"}}</tool_call>`,
			"mcp__ghidra__get_pseudocode", `{"address":"0x401000"}`},
		{"arguments as string", `<tool_call>{"name":"mcp__ghidra__get_pseudocode","arguments":"{\"address\":\"0x10\"}"}</tool_call>`,
			"mcp__ghidra__get_pseudocode", `{"address":"0x10"}`},
		{"qwen3 xml", "<function=mcp__ghidra__get_pseudocode>\n<parameter=address>0x401000</parameter>\n<parameter=max_lines>40</parameter>\n</function>",
			"mcp__ghidra__get_pseudocode", `{"address":"0x401000","max_lines":40}`},
		{"fenced", "```json\n{\"name\":\"kb_record_claim\",\"parameters\":{\"claim\":\"c\"}}\n```",
			"kb_record_claim", `{"claim":"c"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ParseTextCalls(c.text, known)
			if len(got) != 1 || got[0].Name != c.wantName {
				t.Fatalf("got %+v", got)
			}
			var a, b any
			_ = json.Unmarshal(got[0].Args, &a)
			_ = json.Unmarshal([]byte(c.wantArgs), &b)
			if ja, _ := json.Marshal(a); string(ja) != mustCanon(c.wantArgs) {
				t.Fatalf("args %s, want %s", ja, c.wantArgs)
			}
		})
	}
	// Unknown tools and ordinary JSON in prose are left alone.
	for _, text := range []string{
		`<tool_call>{"name":"rm_rf","arguments":{}}</tool_call>`,
		"The struct looks like ```json\n{\"name\":\"config\",\"size\":16}\n```",
	} {
		if got := ParseTextCalls(text, known); len(got) != 0 {
			t.Fatalf("should not recover from %q: %+v", text, got)
		}
	}
}

func mustCanon(s string) string {
	var v any
	_ = json.Unmarshal([]byte(s), &v)
	b, _ := json.Marshal(v)
	return string(b)
}

type scripted struct{ events []llm.StreamEvent }

func (s scripted) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, e := range s.events {
			if !yield(e, nil) {
				return
			}
		}
	}
}
func (s scripted) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for _, e := range s.events {
		acc.Add(e)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestRecoverProviderStream(t *testing.T) {
	text := `<tool_call>{"name":"kb_record_claim","arguments":{"claim":"c"}}</tool_call>`
	inner := scripted{events: []llm.StreamEvent{
		{Type: llm.SEMessageStart},
		{Type: llm.SETextDelta, Text: text[:20]},
		{Type: llm.SETextDelta, Text: text[20:]},
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		{Type: llm.SEMessageStop},
	}}
	n := 0
	p := &RecoverProvider{Inner: inner, OnRecover: func(k int) { n = k }}
	req := llm.CompletionRequest{Tools: []llm.ToolSchema{{Name: "kb_record_claim"}}}
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(context.Background(), req) {
		if err != nil {
			t.Fatal(err)
		}
		acc.Add(ev)
	}
	uses := acc.Message().ToolUses()
	if len(uses) != 1 || uses[0].Name != "kb_record_claim" || string(uses[0].Input) != `{"claim":"c"}` || n != 1 {
		t.Fatalf("uses=%+v n=%d", uses, n)
	}
	if acc.StopReason != "tool_use" {
		t.Fatalf("stop reason %q", acc.StopReason)
	}

	// Not offered in the request: nothing recovered.
	acc = llm.NewAccumulator()
	for ev := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		acc.Add(ev)
	}
	if len(acc.Message().ToolUses()) != 0 {
		t.Fatal("recovered a tool the request did not offer")
	}
}

func TestBreaker(t *testing.T) {
	var cause error
	b := &Breaker{Limit: 2, Cancel: func(err error) { cause = err }}
	in := []byte(`{"address":"0xdead"}`)
	other := []byte(`{"address":"0xbeef"}`)
	ctx := context.Background()

	b.Observe("get", in, true)
	if blocked, _, _ := b.PreToolUse(ctx, "get", in); blocked {
		t.Fatal("blocked after one failure")
	}
	b.Observe("get", in, true)
	if blocked, _, _ := b.PreToolUse(ctx, "get", in); !blocked {
		t.Fatal("not blocked after two identical failures")
	}
	if blocked, _, _ := b.PreToolUse(ctx, "get", other); blocked {
		t.Fatal("different arguments must not be blocked")
	}
	for i := 0; i < 3; i++ { // blocked calls come back as errors and keep counting
		b.Observe("get", in, true)
	}
	if cause != nil {
		t.Fatalf("cancelled too early: %v", cause)
	}
	b.Observe("get", in, true) // 6th = Limit*3
	if !errors.Is(cause, ErrStuck) {
		t.Fatalf("expected ErrStuck, got %v", cause)
	}

	b2 := &Breaker{Limit: 2}
	b2.Observe("get", in, true)
	b2.Observe("get", in, false) // success clears it
	b2.Observe("get", in, true)
	if blocked, _, _ := b2.PreToolUse(ctx, "get", in); blocked {
		t.Fatal("a success should reset the count")
	}
}

func TestRecoverFromReasoningOnlyWhenReplyEmpty(t *testing.T) {
	call := `<tool_call>{"name":"kb_record_claim","arguments":{"claim":"c"}}</tool_call>`
	req := llm.CompletionRequest{Tools: []llm.ToolSchema{{Name: "kb_record_claim"}}}
	run := func(thinking, text string) int {
		evs := []llm.StreamEvent{{Type: llm.SEMessageStart}, {Type: llm.SEThinkingDelta, Text: thinking}}
		if text != "" {
			evs = append(evs, llm.StreamEvent{Type: llm.SETextDelta, Text: text})
		}
		evs = append(evs, llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, llm.StreamEvent{Type: llm.SEMessageStop})
		p := &RecoverProvider{Inner: scripted{events: evs}}
		acc := llm.NewAccumulator()
		for ev := range p.Stream(context.Background(), req) {
			acc.Add(ev)
		}
		n := len(acc.Message().ToolUses())
		// Complete must agree with Stream.
		m, _, _, _ := p.Complete(context.Background(), req)
		if len(m.ToolUses()) != n {
			t.Fatalf("stream found %d, complete found %d", n, len(m.ToolUses()))
		}
		return n
	}
	if n := run("I should call it: "+call, ""); n != 1 {
		t.Fatalf("call only in reasoning with empty reply: recovered %d, want 1", n)
	}
	if n := run("Maybe "+call+"? No, I can answer directly.", "The answer is 42."); n != 0 {
		t.Fatalf("model drafted a call in reasoning then answered in prose: recovered %d, want 0", n)
	}
}
