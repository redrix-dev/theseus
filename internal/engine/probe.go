package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/guard"
)

// ProbeResult says whether an endpoint can make tool calls, and how.
type ProbeResult struct {
	OK bool `json:"ok"`
	// native | recovered | in_reasoning | truncated | no_call | error
	Verdict       string    `json:"verdict"`
	Detail        string    `json:"detail"`
	Text          string    `json:"text"`
	Thinking      string    `json:"thinking"` // head of the reasoning, if any
	ThinkingChars int       `json:"thinking_chars"`
	StopReason    string    `json:"stop_reason"`
	Args          string    `json:"args"`
	Usage         llm.Usage `json:"usage"`
	DurationMS    int64     `json:"duration_ms"`
	MaxTokens     int       `json:"max_tokens"`
}

// probeMinTokens is the output budget the probe allows at least. Reasoning
// models (DeepSeek R1 and similar) can spend a few thousand tokens thinking
// before they emit a call; a small cap makes a capable model look broken.
const probeMinTokens = 8192

// ProbeToolCalling sends one request offering a single tool and checks what
// comes back: a native tool call, one written as text (recoverable), one
// that only appears in the reasoning, a reply cut off by the token cap, or
// none. It is the fastest way to find out whether a model/host pair is usable.
func ProbeToolCalling(ctx context.Context, p config.Profile) ProbeResult {
	prov, err := buildProvider(p, "probe-"+config.NewID(), probeCheck(strings.TrimRight(p.BaseURL, "/")), nil)
	if err != nil {
		return ProbeResult{Verdict: "error", Detail: err.Error()}
	}
	req := llm.CompletionRequest{
		System: []string{"You are a test harness. Use tools when asked."},
		Messages: []llm.Message{llm.UserText(
			`Call the lookup_function tool for address 0x140012a40 with include_callers set to true. Do not answer in prose.`)},
		Tools: []llm.ToolSchema{{
			Name:        "lookup_function",
			Description: "Look up a function by address.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"address":         map[string]any{"type": "string"},
					"include_callers": map[string]any{"type": "boolean"},
				},
				"required": []string{"address"},
			},
		}},
		MaxTokens:   max(p.MaxTokens, probeMinTokens),
		Temperature: p.Temperature,
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	started := time.Now()
	msg, stop, usage, err := prov.Complete(ctx, req)
	return classifyProbe(msg, stop, usage, err, time.Since(started), req.MaxTokens)
}

// classifyProbe turns one probe reply into a verdict. Split out so the
// verdicts are tested without a live endpoint.
func classifyProbe(msg llm.Message, stop string, usage llm.Usage, err error, took time.Duration, maxTokens int) ProbeResult {
	var thinking strings.Builder
	for _, b := range msg.Content {
		if b.Type == llm.BlockThinking {
			thinking.WriteString(b.Thinking)
		}
	}
	res := ProbeResult{
		Usage: usage, DurationMS: took.Milliseconds(), MaxTokens: maxTokens, StopReason: stop,
		Text: truncate(msg.Text(), 2000), Thinking: truncate(thinking.String(), 1500), ThinkingChars: thinking.Len(),
	}
	if err != nil {
		res.Verdict = "error"
		res.Detail = "the endpoint returned an error: " + err.Error()
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "function") || strings.Contains(low, "tool") {
			res.Detail += " — this model or host appears not to accept tools at all; pick a different model or host for agent work"
		}
		return res
	}
	if uses := msg.ToolUses(); len(uses) > 0 {
		res.Verdict, res.Args = "native", string(uses[0].Input)
		res.OK = checkArgs(uses[0].Input)
		res.Detail = "the endpoint returned a structured tool call"
		if !res.OK {
			res.Detail += ", but the arguments were wrong"
		}
		return res
	}
	known := map[string]bool{"lookup_function": true}
	if calls := guard.ParseTextCalls(msg.Text(), known); len(calls) > 0 {
		res.Verdict, res.Args = "recovered", string(calls[0].Args)
		res.OK = checkArgs(calls[0].Args)
		res.Detail = "the model wrote the call as text; recovery turns it into a real call. A host with a working tool parser would be more reliable."
		return res
	}
	if strings.TrimSpace(msg.Text()) == "" {
		if calls := guard.ParseTextCalls(thinking.String(), known); len(calls) > 0 {
			res.Verdict, res.Args = "in_reasoning", string(calls[0].Args)
			res.OK = checkArgs(calls[0].Args)
			res.Detail = "the call only appeared inside the model's reasoning, with no visible reply. Recovery picks it up from there, but this model/host is fragile for agent work."
			return res
		}
	}
	if stop == "max_tokens" {
		res.Verdict = "truncated"
		res.Detail = fmt.Sprintf("the reply hit the %d-token output cap", maxTokens)
		if res.ThinkingChars > 0 && strings.TrimSpace(msg.Text()) == "" {
			res.Detail += " while the model was still reasoning, before it answered. Raise \"Max output tokens\" on this profile, lower reasoning effort, or turn thinking off."
		}
		return res
	}
	res.Verdict = "no_call"
	res.Detail = "no tool call came back"
	if !strings.Contains(strings.ToLower(msg.Text()+thinking.String()), "lookup_function") {
		// A model that was shown the tool almost always names it, even when it
		// declines. One that answers as if no tool existed most likely never
		// received the definition: the model has no function-calling support,
		// or the host drops the tools parameter.
		res.Detail += ". The reply never mentions the lookup_function tool, so the model most likely never saw it: this model has no function calling, or the host strips the tools parameter. It will not work as an agent here; try a tool-capable model or the provider's own API"
	}
	if res.ThinkingChars > 0 {
		res.Detail += " (the model reasoned but did not call the tool; reasoning-only models such as the original DeepSeek R1 do not support function calling)"
	}
	return res
}

func checkArgs(raw json.RawMessage) bool {
	var a map[string]any
	if json.Unmarshal(raw, &a) != nil {
		return false
	}
	addr, _ := a["address"].(string)
	return strings.EqualFold(strings.TrimSpace(addr), "0x140012a40")
}
