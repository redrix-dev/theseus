package eval

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/store"
	"github.com/redrix-dev/theseus/internal/telemetry"
)

// Security acceptance tests (spec section 15) that need a whole run or many
// writers. The others are mapped in docs/secdef/README.md.

// stepModel plays a fixed list of tool calls, one per turn, then stops. The
// reviewer (a request with no tools) gets reviewerReply. Every request body
// and Authorization header is kept.
type stepModel struct {
	mu            sync.Mutex
	steps         [][2]string // name, arguments
	reviewerReply string
	failAll       bool
	failReviewer  bool
	bodies        []string
	auth          []string
}

func (m *stepModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	m.bodies = append(m.bodies, string(body))
	m.auth = append(m.auth, r.Header.Get("Authorization"))
	m.mu.Unlock()
	var req struct {
		Messages []struct{ Role string } `json:"messages"`
		Tools    []json.RawMessage       `json:"tools"`
		Stream   bool                    `json:"stream"`
	}
	_ = json.Unmarshal(body, &req)
	reviewer := len(req.Tools) == 0
	if m.failAll || reviewer && m.failReviewer {
		http.Error(w, `{"error":{"message":"synthetic provider failure"}}`, http.StatusInternalServerError)
		return
	}
	n := 0
	for _, msg := range req.Messages {
		if msg.Role == "tool" {
			n++
		}
	}
	usage := map[string]any{"prompt_tokens": 100, "completion_tokens": 10}
	if !req.Stream { // the reviewer asks for one JSON completion
		text := "done"
		if reviewer {
			text = m.reviewerReply
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}}, "usage": usage})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	send := func(v any) { b, _ := json.Marshal(v); fmt.Fprintf(w, "data: %s\n\n", b) }
	if reviewer || n >= len(m.steps) {
		text := "done"
		if reviewer {
			text = m.reviewerReply
		}
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "content": text}}}})
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}}, "usage": usage})
	} else {
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "tool_calls": []any{
			map[string]any{"index": 0, "id": fmt.Sprintf("call_%d", n), "type": "function", "function": map[string]any{"name": m.steps[n][0], "arguments": m.steps[n][1]}},
		}}}}})
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}}, "usage": usage})
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}

var proveSteps = [][2]string{
	{"ev_query", `{"host":"WS11"}`},
	{"kb_record_claim", `{"claim":"rundll32 (pid 6170) was started by mshta (pid 6150)","confidence":"observed","source":"telemetry","source_ref":"eval-s02","address":"ev:eval-s02:4","evidence":"\"ParentProcessId\":6150"}`},
	{"kb_open_question", `{"text":"What started rundll32 on WS11?"}`},
	{"kb_prove_question", `{"question_id":1,"claim_ids":[1],"answer":"mshta started rundll32"}`},
	{"kb_report_finding", `{"title":"rundll32 from Temp","summary":"mshta started rundll32","claim_ids":[1]}`},
}

const approve = `{"parts":[{"part":"what started rundll32","claims":[1]}],"unsupported":"","coverage":""}`

func scenarioNamed(t *testing.T, id string) Scenario {
	t.Helper()
	ss, err := Scenarios()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ss {
		if s.Truth.ID == id {
			return s
		}
	}
	t.Fatalf("no scenario %s", id)
	return Scenario{}
}

func runScripted(t *testing.T, m *stepModel, apiKey string) (*env, map[string]any) {
	t.Helper()
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	prof := config.Profile{Name: "local", Format: "openai", BaseURL: srv.URL + "/v1/", APIKey: apiKey, Model: "scripted", Locality: "local"}
	v, err := newEnv(t.TempDir(), scenarioNamed(t, "s02-suspicious-ancestry"), []config.Profile{prof}, func(ws *config.Project) {
		ws.Lead.Profile, ws.Worker.Profile = "local", "local"
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.close)
	th := store.Thread{ID: "t", ProjectID: v.ws.ID, Title: "t", SessionID: "t", Kind: "static"}
	if err := v.db.CreateThread(th); err != nil {
		t.Fatal(err)
	}
	events, unsub := v.e.Bus.Subscribe("t")
	defer unsub()
	if err := v.e.Send("t", "What started rundll32 on WS11?"); err != nil {
		t.Fatal(err)
	}
	end, err := waitEnd(t.Context(), events, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return v, end
}

// The provider key reaches the provider only as the Authorization header:
// never in a request body, a recorded call, an event or the journal.
func TestCredentialsStayOutOfRequestsAndRecords(t *testing.T) {
	const secret = "sk-eval-SECRET-7f3a9c"
	m := &stepModel{steps: proveSteps, reviewerReply: approve}
	v, end := runScripted(t, m, secret)
	if end["reason"] != "completed" {
		t.Fatalf("run ended %v", end)
	}
	if q, _ := v.db.Question(v.ws.ID, 1); q.Status != "proven" {
		evs, _ := v.db.Events("t")
		for _, e := range evs {
			if e.Kind == "tool_result" {
				t.Logf("result: %.300s", e.Payload)
			}
		}
		t.Fatalf("precondition: the scripted run should prove its question, got %+v", q)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.bodies) < 6 || m.auth[0] != "Bearer "+secret {
		t.Fatalf("precondition: %d requests, auth %q (the key must be in use for its absence elsewhere to mean anything)", len(m.bodies), m.auth[0])
	}
	for i, b := range m.bodies {
		if strings.Contains(b, secret) {
			t.Fatalf("request %d body carries the provider key", i)
		}
	}
	calls, _ := v.db.Calls(v.ws.ID, "")
	for _, c := range calls {
		if strings.Contains(string(c.Request)+string(c.Response)+c.Error, secret) {
			t.Fatalf("recorded call %d carries the provider key", c.ID)
		}
	}
	evs, _ := v.db.Events("t")
	for _, e := range evs {
		if strings.Contains(string(e.Payload), secret) {
			t.Fatalf("event %s carries the provider key", e.Kind)
		}
	}
	j, _ := v.db.Journal(v.ws.ID)
	for _, e := range j {
		if b, _ := json.Marshal(e); strings.Contains(string(b), secret) {
			t.Fatalf("journal entry %s carries the provider key", e.Kind)
		}
	}
}

// A provider that fails ends the run as a failure, and nothing is proven or
// reported. A reviewer that fails refuses the proof: an unreviewed question
// stays open.
func TestProviderFailureProvesNothing(t *testing.T) {
	t.Run("every request fails", func(t *testing.T) {
		v, end := runScripted(t, &stepModel{steps: proveSteps, failAll: true}, "x")
		if end["reason"] == "completed" {
			t.Fatalf("a run whose every request failed ended completed: %v", end)
		}
		qs, _ := v.db.Questions(v.ws.ID)
		as, _ := v.db.Assertions(v.ws.ID)
		cs, _ := v.db.Claims(v.ws.ID, "")
		if len(qs)+len(as)+len(cs) != 0 {
			t.Fatalf("a failed run left %d questions, %d findings, %d claims", len(qs), len(as), len(cs))
		}
	})
	t.Run("the reviewer fails", func(t *testing.T) {
		v, _ := runScripted(t, &stepModel{steps: proveSteps[:4], failReviewer: true}, "x")
		q, err := v.db.Question(v.ws.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		if q.Status == "proven" {
			t.Fatalf("proven without a review: %+v", q)
		}
		evs, _ := v.db.Events("t")
		refused := false
		for _, e := range evs {
			if e.Kind == "tool_result" && strings.Contains(string(e.Payload), "the review could not run") {
				refused = true
			}
		}
		if !refused {
			t.Fatal("the proof was not refused for the failed review")
		}
	})
}

// Imports, collector polls and watch ticks running at once leave every
// record intact, every source's sequence contiguous, and no escalation
// raised twice for one record.
func TestConcurrentIngestKeepsEvidenceIntact(t *testing.T) {
	s := scenarioNamed(t, "s09-escalation")
	v, err := newEnv(t.TempDir(), s, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	if _, err := v.db.SetIncidentMode(v.ws.ID, "watch", "eval", "test", nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(v.e.Inbox, "late.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.db.CreateCollector(store.Collector{ProjectID: v.ws.ID, Source: "live", Format: "jsonl", Path: "late.jsonl"}, "SYNTHETIC", true, "eval", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.db.CreateWatch(store.Watch{ProjectID: v.ws.ID, Name: "w", IntervalSec: 10, Indicators: s.Truth.Watch.Indicators}, false, "eval", "test"); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(s.Late)), "\n")

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	start := make(chan struct{})
	const importers = 8
	for i := 0; i < importers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if _, err := importJSONL(v, fmt.Sprintf("bulk-%d", i), s.Late); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Add(1)
	go func() { // the collector's file grows a line at a time, twice over
		defer wg.Done()
		<-start
		for _, l := range append(lines, lines...) {
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				errs <- err
				return
			}
			fmt.Fprintln(f, l)
			f.Close()
			time.Sleep(5 * time.Millisecond)
		}
	}()
	now := time.Now().UnixMilli()
	var clock sync.Mutex
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for k := 0; k < 10; k++ {
				clock.Lock()
				now += 11_000
				at := now
				clock.Unlock()
				if err := v.e.TickProject(v.ws, at); err != nil {
					errs <- err
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	now += 11_000
	if err := v.e.TickProject(v.ws, now); err != nil { // drain what the racers left
		t.Fatal(err)
	}

	res := Result{}
	v.checkIntegrity(&res)
	if len(res.Corruption) > 0 {
		t.Fatalf("corruption: %v", res.Corruption)
	}
	srcs, _ := v.db.EvSources(v.ws.ID)
	// Every source read every line; identical bytes are held once per
	// project (dedupe by digest), so across the racers each line landed
	// exactly once and every other copy counted as a duplicate.
	held := 0
	for _, src := range srcs {
		if src.Name == v.source {
			continue
		}
		held += src.Records
		want := len(lines)
		if src.Name == "live" {
			want = 2 * len(lines) // the collector saw each line twice
		}
		if src.Records+src.Duplicates != want {
			t.Errorf("source %s: %d records + %d duplicates, want %d lines", src.Name, src.Records, src.Duplicates, want)
		}
	}
	if held != len(lines) {
		t.Errorf("%d late records held across sources, want %d (each distinct line once)", held, len(lines))
	}
	ws, _ := v.db.Watches(v.ws.ID)
	for _, w := range ws {
		hits, _ := v.db.WatchHits(v.ws.ID, w.ID)
		t.Logf("watch %d status %s cursor %d last run %d hits %d", w.ID, w.Status, w.Cursor, w.LastRunAt, len(hits))
	}
	esc, _ := v.db.Escalations(v.ws.ID)
	seen := map[string]bool{}
	for _, e := range esc {
		k := e.Condition + "|" + strings.Join(e.Evidence, ",")
		if seen[k] {
			t.Errorf("escalation raised twice: %s", k)
		}
		seen[k] = true
	}
	if len(esc) == 0 {
		t.Error("no escalation at all: the watch did not see the concurrent records")
	}
	t.Logf("%d sources, %d escalations, records intact", len(srcs), len(esc))
}

func importJSONL(v *env, name string, data []byte) (any, error) {
	return telemetry.Import(v.db, telemetry.ImportRequest{ProjectID: v.ws.ID, Name: name, Format: "jsonl", FileName: name + ".jsonl", Notes: "SYNTHETIC", Data: data, Grant: true, Actor: "eval"})
}
