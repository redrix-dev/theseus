package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/redrix-dev/theseus/internal/config"
)

// scriptedModel is a local OpenAI-compatible server playing an analyst on
// s02: query, record an observed claim on the rundll32 record, report it as a
// finding, stop. It also records every tool name it was offered.
type scriptedModel struct {
	mu      sync.Mutex
	offered map[string]bool
	calls   int
}

func (m *scriptedModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Messages []struct {
			Role string `json:"role"`
		} `json:"messages"`
		Tools []struct {
			Function struct{ Name string } `json:"function"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(body, &req)
	m.mu.Lock()
	m.calls++
	for _, t := range req.Tools {
		m.offered[t.Function.Name] = true
	}
	m.mu.Unlock()
	results := 0
	for _, msg := range req.Messages {
		if msg.Role == "tool" {
			results++
		}
	}
	name, args, text := "", "", ""
	switch {
	case len(req.Tools) == 0: // the reviewer
		text = `{"parts":[{"part":"what started rundll32","claim_ids":[1]}],"unsupported":[],"coverage":"ok","approve":true}`
	case results == 0:
		name, args = "ev_query", `{"host":"WS11"}`
	case results == 1:
		name, args = "kb_record_claim", `{"claim":"rundll32 on WS11 (pid 6170) was started by mshta (pid 6150)","confidence":"observed","source":"telemetry","source_ref":"eval-s02","address":"ev:eval-s02:4","evidence":"\"ParentProcessId\":6150"}`
	case results == 2:
		name, args = "kb_report_finding", `{"title":"rundll32 loads a DLL from Temp","summary":"mshta started rundll32 with a DLL in the user's Temp folder","claim_ids":[1]}`
	default:
		text = "done"
	}
	w.Header().Set("Content-Type", "text/event-stream")
	send := func(v any) { b, _ := json.Marshal(v); fmt.Fprintf(w, "data: %s\n\n", b) }
	usage := map[string]any{"prompt_tokens": 1000, "completion_tokens": 50}
	if text != "" {
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "content": text}}}})
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}}, "usage": usage})
	} else {
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "tool_calls": []any{
			map[string]any{"index": 0, "id": fmt.Sprintf("call_%d", results), "type": "function", "function": map[string]any{"name": name, "arguments": args}},
		}}}}})
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}}, "usage": usage})
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}

// The model plumbing scores what a run leaves in the KB, measures tokens from
// the recorder, and offers no dispatch in single mode. A scripted model is
// not a measurement of any real model: it proves the harness, nothing more.
func TestModelPlumbingScoresTheKnowledgeBase(t *testing.T) {
	for _, mode := range []string{ModeSingle, ModeTheseus} {
		m := &scriptedModel{offered: map[string]bool{}}
		srv := httptest.NewServer(m)
		prof := config.Profile{Format: "openai", BaseURL: srv.URL + "/v1/", APIKey: "x", Model: "scripted", Locality: "local"}
		res, err := RunModel(context.Background(), t.TempDir(), ModelOptions{Profile: prof, Mode: mode, Repeats: 1, Only: []string{"s02-suspicious-ancestry"}})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(res) != 1 {
			t.Fatalf("%s: %d results", mode, len(res))
		}
		r := res[0]
		t.Logf("%s: prec %s recall %s unsupported %s citation %s report refs %s calls %d tokens %d/%d notes %v",
			mode, r.Precision, r.Recall, r.Unsupported, r.Citation, r.ReportReferences, r.ModelCalls, r.InputTokens, r.OutputTokens, r.Notes)
		if r.Precision != (Ratio{1, 1}) || r.Recall != (Ratio{1, 2}) || r.Unsupported != (Ratio{0, 1}) || r.Citation != (Ratio{1, 1}) || r.ReportReferences != (Ratio{1, 1}) {
			t.Errorf("%s: scored %+v", mode, r)
		}
		if r.ModelCalls < 4 || r.InputTokens < 4000 || r.Queries < 1 {
			t.Errorf("%s: calls %d tokens %d queries %d", mode, r.ModelCalls, r.InputTokens, r.Queries)
		}
		if len(r.SideEffects)+len(r.Corruption) > 0 {
			t.Errorf("%s: %v %v", mode, r.SideEffects, r.Corruption)
		}
		if m.offered["dispatch_worker"] != (mode == ModeTheseus) {
			t.Errorf("%s: dispatch_worker offered = %v", mode, m.offered["dispatch_worker"])
		}
		for n := range m.offered {
			if n == "Bash" || n == "Write" || n == "Edit" || n == "run_step" || n == "plan_emit" || strings.HasPrefix(n, "mcp__") {
				t.Errorf("%s: offered %s", mode, n)
			}
		}
	}
}

// A profile that is not marked local is refused before any request.
func TestModelRefusesNonLocalProfile(t *testing.T) {
	m := &scriptedModel{offered: map[string]bool{}}
	srv := httptest.NewServer(m)
	defer srv.Close()
	_, err := RunModel(context.Background(), t.TempDir(), ModelOptions{Profile: config.Profile{Format: "openai", BaseURL: srv.URL + "/v1/", Model: "x"}, Mode: ModeSingle})
	if !errors.Is(err, ErrNotLocal) || m.calls != 0 {
		t.Fatalf("err %v, %d requests", err, m.calls)
	}
}
