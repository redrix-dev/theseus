package api

import (
	"encoding/json"
	"fmt"
	"sort"
)

// Section is one slice of a request, sized.
type Section struct {
	Label  string `json:"label"`
	Group  string `json:"group"` // system | tools | messages
	Chars  int    `json:"chars"`
	Tokens int    `json:"tokens"` // estimate: chars / 4
}

// ContextBreakdown sizes every part of a recorded request: system prompt
// segments, each tool schema, and the conversation by role and block type.
// Token counts are estimates (chars/4); the call's input_tokens is the truth.
type ContextBreakdown struct {
	Sections []Section      `json:"sections"`
	Totals   map[string]int `json:"totals"` // group -> estimated tokens
}

func est(chars int) int { return (chars + 3) / 4 }

// Breakdown sizes a recorded request (see guard.recordedRequest).
func Breakdown(raw json.RawMessage) ContextBreakdown {
	var req struct {
		System []string `json:"system"`
		Tools  []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"input_schema"`
		} `json:"tools"`
		Messages []struct {
			Role    string `json:"role"`
			Content []struct {
				Type     string          `json:"type"`
				Text     string          `json:"text"`
				Thinking string          `json:"thinking"`
				Name     string          `json:"name"`
				Input    json.RawMessage `json:"input"`
				Content  json.RawMessage `json:"content"`
			} `json:"content"`
		} `json:"messages"`
	}
	out := ContextBreakdown{Totals: map[string]int{}}
	if json.Unmarshal(raw, &req) != nil {
		return out
	}
	add := func(group, label string, chars int) {
		out.Sections = append(out.Sections, Section{Label: label, Group: group, Chars: chars, Tokens: est(chars)})
		out.Totals[group] += est(chars)
	}
	for i, s := range req.System {
		add("system", fmt.Sprintf("system segment %d", i+1), len(s))
	}
	for _, t := range req.Tools {
		add("tools", t.Name, len(t.Name)+len(t.Description)+len(t.InputSchema))
	}
	// Messages are grouped by kind so a bloated tool result stands out.
	type agg struct{ chars, n int }
	kinds := map[string]*agg{}
	largest := map[string]int{}
	for _, m := range req.Messages {
		for _, c := range m.Content {
			label := m.Role + " " + c.Type
			n := len(c.Text) + len(c.Thinking) + len(c.Input) + len(c.Content)
			if c.Type == "tool_use" && c.Name != "" {
				label = "tool call " + c.Name
			}
			if kinds[label] == nil {
				kinds[label] = &agg{}
			}
			kinds[label].chars += n
			kinds[label].n++
			if n > largest[label] {
				largest[label] = n
			}
		}
	}
	labels := make([]string, 0, len(kinds))
	for l := range kinds {
		labels = append(labels, l)
	}
	sort.Slice(labels, func(i, j int) bool { return kinds[labels[i]].chars > kinds[labels[j]].chars })
	for _, l := range labels {
		a := kinds[l]
		add("messages", fmt.Sprintf("%s ×%d (largest %d chars)", l, a.n, largest[l]), a.chars)
	}
	return out
}
