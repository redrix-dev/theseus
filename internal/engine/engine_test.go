package engine

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/store"
)

// fakeModel is an OpenAI-compatible chat endpoint with a script per agent.
// It tells lead from worker by the system prompt, and advances by counting
// the tool results already in the conversation. With plannerMode set, the
// planner (fresh-context calls) and the main agent's prove-first script
// are added for the planner-split flow.
type fakeModel struct {
	mu          sync.Mutex
	seen        []string
	sessions    map[string]map[string]bool // agent -> session header values
	agents      []string
	plannerMode bool
}

type oaMsg struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

func (f *fakeModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Messages []oaMsg `json:"messages"`
		Stream   bool    `json:"stream"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	system := ""
	user := ""
	results := 0
	for _, m := range req.Messages {
		if m.Role == "system" {
			system += fmt.Sprint(m.Content)
		}
		if m.Role == "user" {
			user = fmt.Sprint(m.Content)
		}
		if m.Role == "tool" {
			results++
		}
	}
	if f.plannerMode && strings.Contains(system, "You are the planner") {
		f.mu.Lock()
		f.seen = append(f.seen, fmt.Sprintf("planner:round1=%v", strings.Contains(user, "planning round 1")))
		f.mu.Unlock()
		planned := `{"open_questions":["What does main return?"],"intents":[{"question":"Find what main returns","addresses":["0x401000"],"context":"fresh read"}],"done":false,"reason":"survey"}`
		if !strings.Contains(user, "planning round 1") {
			planned = `{"open_questions":[],"intents":[],"done":true,"reason":"claim 1 answers the question"}`
		}
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "content": planned}, "finish_reason": "stop"}}})
			fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", b)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": planned}, "finish_reason": "stop"}}, "usage": map[string]any{"prompt_tokens": 300, "completion_tokens": 20}})
		w.Write(b)
		return
	}
	worker := strings.Contains(system, "reverse-engineering worker")
	chat := strings.Contains(system, "chat-first hunting session")
	f.mu.Lock()
	if f.sessions == nil {
		f.sessions = map[string]map[string]bool{}
	}
	who := "lead"
	if worker {
		who = "worker"
	} else if strings.Contains(system, "You review whether") {
		who = "reviewer"
	}
	if f.sessions[who] == nil {
		f.sessions[who] = map[string]bool{}
	}
	f.sessions[who][r.Header.Get("x-opencode-session")] = true
	f.agents = append(f.agents, r.Header.Get("User-Agent")+"|"+r.Header.Get("X-Extra"))
	f.mu.Unlock()
	if strings.Contains(system, "You review whether recorded evidence") {
		f.mu.Lock()
		f.seen = append(f.seen, "reviewer")
		f.mu.Unlock()
		verdict := `{"parts":[{"part":"what main returns","claims":[1]}],"unsupported":""}`
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "content": verdict}, "finish_reason": "stop"}}})
			fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", b)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": verdict}, "finish_reason": "stop"}}, "usage": map[string]any{"prompt_tokens": 300, "completion_tokens": 10}})
		w.Write(b)
		return
	}

	type call struct{ name, args string }
	var text string
	var tc *call
	switch {
	// The chat lane: probe, record the probe's output as a dynamic claim
	// (quoting it exactly), then stop. Exercises the receipts path end to
	// end: the probe's output reaches the corpus through runAgent's
	// tool_result recording, so the claim machine-verifies.
	case chat && results == 0:
		tc = &call{"run_step", `{"description":"current user","tool":"cmd","script":"whoami"}`}
	case chat && results == 1:
		tc = &call{"kb_record_claim", `{"claim":"the shell runs as user DESKBOX-cody","confidence":"observed","source":"dynamic","evidence":"DESKBOX\\cody"}`}
	case chat:
		text = "The probe is recorded as a verified dynamic claim."
	case f.plannerMode && !worker && results == 0:
		tc = &call{"Read", `{"file_path":"main.c"}`}
	case f.plannerMode && !worker && results == 1:
		tc = &call{"kb_prove_question", `{"question_id":1,"claim_ids":[1],"answer":"main returns 0"}`}
	case f.plannerMode && !worker:
		text = "Question 1 is proven: main returns 0."
	case !worker && results == 0:
		tc = &call{"Read", `{"file_path":"main.c"}`}
	case !worker && results == 1:
		tc = &call{"kb_open_question", `{"text":"What does main return?"}`}
	case !worker && results == 2:
		tc = &call{"dispatch_worker", `{"intent":"Find what main returns","addresses":["0x401000"]}`}
	case !worker && results == 3:
		tc = &call{"kb_prove_question", `{"question_id":1,"claim_ids":[1],"answer":"main returns 0"}`}
	case !worker:
		text = "Question 1 is proven: main returns 0 (observed in the decompiler)."
	case worker && results == 0:
		// The worker writes its call as text, the way a host with a broken
		// tool parser delivers it. Recovery must turn it into a real call.
		text = `I'll record it.<tool_call>{"name":"kb_record_claim","arguments":{"claim":"main returns 0","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x401000","evidence":"return 0;"}}</tool_call>`
	default:
		text = "main returns 0. Recorded as claim 1."
	}
	f.mu.Lock()
	label := "lead"
	if worker {
		label = "worker"
	}
	f.seen = append(f.seen, fmt.Sprintf("%s:%d", label, results))
	f.mu.Unlock()

	w.Header().Set("Content-Type", "text/event-stream")
	send := func(v any) {
		b, _ := json.Marshal(v)
		fmt.Fprintf(w, "data: %s\n\n", b)
	}
	if text != "" {
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "content": text}}}})
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}}, "usage": map[string]any{"prompt_tokens": 1000, "completion_tokens": 50}})
	} else {
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "tool_calls": []any{
			map[string]any{"index": 0, "id": fmt.Sprintf("call_%s_%d", label, results), "type": "function", "function": map[string]any{"name": tc.name, "arguments": tc.args}},
		}}}}})
		send(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}}, "usage": map[string]any{"prompt_tokens": 1000, "completion_tokens": 50}})
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}

func TestLeadDispatchesWorkerAndProves(t *testing.T) {
	model := &fakeModel{}
	srv := httptest.NewServer(model)
	defer srv.Close()

	dir := t.TempDir()
	cfg, err := config.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dir, "deck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ws := config.DefaultProject(reveng.Pack, "test", dir)
	// The worker reads this file, so the evidence it quotes is a recorded
	// acquisition: the proof re-evaluates the selection against it.
	if err := os.WriteFile(filepath.Join(dir, "main.c"), []byte("int main(void) { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ws.MCP = nil // no Ghidra in this test
	ws.Lead.Profile, ws.Worker.Profile = "fake", "fake"
	ws.Lead.Tools = reveng.Pack.Tools.Roles["lead"]
	ws.Worker.Tools = reveng.Pack.Tools.Roles["worker"]
	err = cfg.Update(func(a *config.App) error {
		a.Profiles = []config.Profile{{Name: "fake", Format: "openai", BaseURL: srv.URL + "/v1/", APIKey: "x", Model: "fake-1", InputPrice: 1, OutputPrice: 2,
			SessionHeader: "x-opencode-session", Headers: map[string]string{"X-Extra": "yes"}}}
		a.Projects = []config.Project{ws}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	e := New(cfg, db, dir, testPacks)
	th := store.Thread{ID: "t1", ProjectID: ws.ID, Title: "New thread", SessionID: "t1"}
	if err := db.CreateThread(th); err != nil {
		t.Fatal(err)
	}
	events, unsub := e.Bus.Subscribe("t1")
	defer unsub()
	if err := e.Send("t1", "What does main return?"); err != nil {
		t.Fatal(err)
	}

	var end map[string]any
	timeout := time.After(30 * time.Second)
	for end == nil {
		select {
		case ev := <-events:
			if ev.Kind == "run_end" {
				_ = json.Unmarshal(ev.Payload, &end)
			}
		case <-timeout:
			t.Fatalf("run did not finish; model saw %v", model.seen)
		}
	}
	if end["reason"] != "completed" {
		t.Fatalf("run ended %v; model saw %v", end, model.seen)
	}

	claims, _ := db.Claims(ws.ID, "")
	if len(claims) != 1 || claims[0].Agent != "worker-1" || claims[0].Confidence != "observed" {
		t.Fatalf("claims: %+v", claims)
	}
	g, _ := db.Question(ws.ID, 1)
	if g.Status != "proven" {
		t.Fatalf("question not proven: %+v (model saw %v)", g, model.seen)
	}

	calls, _ := db.Calls(ws.ID, "t1")
	recovered := 0
	agents := map[string]int{}
	for _, c := range calls {
		recovered += c.RecoveredCalls
		agents[c.Agent]++
	}
	if recovered != 1 {
		t.Fatalf("expected 1 recovered call recorded, got %d", recovered)
	}
	if agents["lead"] != 5 || agents["worker-1"] != 2 || agents["reviewer"] != 1 {
		t.Fatalf("calls per agent: %v", agents)
	}
	// OpenCode Go needs a stable session header per conversation and a
	// client User-Agent. Lead: one session for all four calls; worker and
	// reviewer: their own.
	model.mu.Lock()
	ls, ws1, rs := model.sessions["lead"], model.sessions["worker"], model.sessions["reviewer"]
	if len(ls) != 1 || ls[""] || len(ws1) != 1 || ws1[""] || len(rs) != 1 {
		t.Fatalf("session headers: lead=%v worker=%v reviewer=%v", ls, ws1, rs)
	}
	for k := range ls {
		if ws1[k] || rs[k] {
			t.Fatalf("worker or reviewer reused the lead's session %q", k)
		}
	}
	for _, a := range model.agents {
		if a != "theseus/0.1|yes" {
			t.Fatalf("User-Agent|X-Extra = %q", a)
		}
	}
	model.mu.Unlock()
	if cost, _ := end["cost_usd"].(float64); cost <= 0 {
		t.Fatalf("cost not tracked: %v", end["cost_usd"])
	}

	evs, _ := db.Events("t1")
	kinds := map[string]int{}
	for _, ev := range evs {
		kinds[ev.Kind]++
	}
	for _, k := range []string{"user", "run_start", "worker_start", "worker_end", "tool_use", "tool_result", "claim", "question", "text", "run_end"} {
		if kinds[k] == 0 {
			t.Fatalf("no %q event stored; kinds=%v", k, kinds)
		}
	}
	if kinds["delta"] != 0 {
		t.Fatal("deltas must not be stored")
	}

	// The recorded request is what the model was sent: the allowlist holds.
	full, _ := db.Call(calls[len(calls)-1].ID) // first call (list is newest first)
	var req struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(full.Request, &req)
	var names []string
	for _, tl := range req.Tools {
		names = append(names, tl.Name)
	}
	for _, n := range names {
		allowed := false
		for _, a := range reveng.Pack.Tools.Roles["lead"] {
			if a == n {
				allowed = true
			}
		}
		if !allowed {
			t.Fatalf("tool %q sent to the lead but not in its allowlist (%v)", n, names)
		}
	}
}

// TestPlannerSplitRunsTheObjective: with planner_mode on, the planner (fresh
// context per round) opens the question and authors the worker intent, the
// engine executes it, and the main agent proves from a small context.
// The planner never sees a conversation; the main agent never sees the
// worker's transcript — the KB is the only bridge.
func TestPlannerSplitRunsTheObjective(t *testing.T) {
	model := &fakeModel{plannerMode: true}
	srv := httptest.NewServer(model)
	defer srv.Close()

	dir := t.TempDir()
	cfg, err := config.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dir, "deck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ws := config.DefaultProject(reveng.Pack, "test", dir)
	// The worker reads this file, so the evidence it quotes is a recorded
	// acquisition: the proof re-evaluates the selection against it.
	if err := os.WriteFile(filepath.Join(dir, "main.c"), []byte("int main(void) { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ws.MCP = nil
	ws.Lead.Profile, ws.Worker.Profile = "fake", "fake"
	yes := true
	ws.PlannerMode = &yes
	ws.Lead.Tools = reveng.Pack.Tools.Roles["lead"]
	ws.Worker.Tools = reveng.Pack.Tools.Roles["worker"]
	err = cfg.Update(func(a *config.App) error {
		a.Profiles = []config.Profile{{Name: "fake", Format: "openai", BaseURL: srv.URL + "/v1/", APIKey: "x", Model: "fake-1", InputPrice: 1, OutputPrice: 2}}
		a.Projects = []config.Project{ws}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	e := New(cfg, db, dir, testPacks)
	th := store.Thread{ID: "t1", ProjectID: ws.ID, Title: "New thread", SessionID: "t1"}
	if err := db.CreateThread(th); err != nil {
		t.Fatal(err)
	}
	events, unsub := e.Bus.Subscribe("t1")
	defer unsub()
	if err := e.Send("t1", "What does main return?"); err != nil {
		t.Fatal(err)
	}

	var end map[string]any
	timeout := time.After(30 * time.Second)
	for end == nil {
		select {
		case ev := <-events:
			if ev.Kind == "run_end" {
				_ = json.Unmarshal(ev.Payload, &end)
			}
		case <-timeout:
			t.Fatalf("run did not finish; model saw %v", model.seen)
		}
	}
	if end["reason"] != "completed" {
		t.Fatalf("run ended %v; model saw %v", end, model.seen)
	}

	// The planner opened exactly one question, stamped with the case.
	g, _ := db.Question(ws.ID, 1)
	if g.Status != "proven" || g.ObjectiveID != 1 || g.Answer != "main returns 0" {
		t.Fatalf("question not proven through the planner flow: %+v", g)
	}
	// The worker recorded the claim; the planner ran exactly two rounds
	// (survey, then done); the main agent proved and reported.
	calls, _ := db.Calls(ws.ID, "t1")
	agents := map[string]int{}
	for _, c := range calls {
		agents[c.Agent]++
	}
	if agents["planner"] != 2 {
		t.Fatalf("planner should run two rounds, got %v", agents)
	}
	if agents["worker-1"] != 2 || agents["lead"] != 3 {
		t.Fatalf("worker/main-agent calls: %v", agents)
	}
	claims, _ := db.Claims(ws.ID, "")
	if len(claims) != 1 || claims[0].Agent != "worker-1" {
		t.Fatalf("claims: %+v", claims)
	}
	// The planner's bounded projection carried the case, never the
	// operator's raw message as a conversation.
	model.mu.Lock()
	defer model.mu.Unlock()
	rounds := 0
	for _, s := range model.seen {
		if strings.HasPrefix(s, "planner:round1=") {
			rounds++
		}
	}
	if rounds != 2 {
		t.Fatalf("expected two planner rounds, saw %v", model.seen)
	}
}
