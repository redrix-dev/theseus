package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/pack/packtest"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/store"
)

// promptKeeper answers every request with plain text and keeps the system
// prompt it was sent, so a test can read what the run actually assembled.
type promptKeeper struct {
	mu       sync.Mutex
	systems  []string
	requests int
}

func (m *promptKeeper) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Stream   bool `json:"stream"`
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		} `json:"messages"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	var sys strings.Builder
	for _, msg := range req.Messages {
		if msg.Role == "system" {
			sys.WriteString(fmt.Sprint(msg.Content))
		}
	}
	m.mu.Lock()
	m.systems = append(m.systems, sys.String())
	m.requests++
	m.mu.Unlock()

	text := "Nothing further."
	if req.Stream {
		w.Header().Set("Content-Type", "text/event-stream")
		b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}}, "usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 5}})
		fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", b)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}}, "usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 5}})
	_, _ = w.Write(b)
}

func packTestEnv(t *testing.T, p *pack.Pack) (*Engine, *store.DB, config.Project, *promptKeeper) {
	t.Helper()
	model := &promptKeeper{}
	srv := httptest.NewServer(model)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	cfg, err := config.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dir, "deck.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	ws := config.DefaultProject(p, "docs", dir)
	ws.MCP = nil
	ws.DynamicRole.Profile = "fake"
	err = cfg.Update(func(a *config.App) error {
		a.Profiles = []config.Profile{{Name: "fake", Format: "openai", BaseURL: srv.URL + "/v1/", APIKey: "x", Model: "fake-1"}}
		a.Projects = []config.Project{ws}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, db, dir, pack.MustRegistry(reveng.Pack, packtest.Pack))
	return e, db, ws, model
}

// A project that selects the documents pack runs on the documents voice and
// methodology, not THESEUS's. Mutation: resolve the default pack instead of
// ws.Pack and this fails.
func TestPackSelectionReachesTheRun(t *testing.T) {
	e, db, ws, model := packTestEnv(t, packtest.Pack)
	if ws.Pack != "documents" {
		t.Fatalf("a workspace built from a pack must record its id, got %q", ws.Pack)
	}
	if strings.Contains(strings.Join(ws.Lead.Tools, ","), "mcp__") {
		t.Fatalf("the documents pack's lead allowlist must not hold MCP tools: %v", ws.Lead.Tools)
	}

	th := store.Thread{ID: "t-doc", ProjectID: ws.ID, Title: "New thread", Kind: "dynamic"}
	th.SessionID = th.ID
	if err := db.CreateThread(th); err != nil {
		t.Fatal(err)
	}
	events, unsub := e.Bus.Subscribe(th.ID)
	defer unsub()
	if err := e.Send(th.ID, "Summarise the retention clause."); err != nil {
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
			t.Fatalf("run did not finish; model saw %d requests", model.requests)
		}
	}
	if end["reason"] != "completed" {
		t.Fatalf("run ended %v", end)
	}

	sys := strings.Join(model.systems, "\n---\n")
	if !strings.Contains(sys, packtest.Pack.Prompts.Dynamic) {
		t.Fatalf("the documents dynamic prompt did not reach the model:\n%s", sys)
	}
	if !strings.Contains(sys, packtest.Pack.Methodology) {
		t.Fatalf("the documents methodology did not reach the model:\n%s", sys)
	}
	if strings.Contains(sys, "reverse engineer") || strings.Contains(sys, "Ghidra") {
		t.Fatalf("THESEUS's voice leaked into a documents run:\n%s", sys)
	}
	if !strings.Contains(sys, packtest.Pack.Authorization) {
		t.Fatalf("the pack's authorization did not reach the model:\n%s", sys)
	}
}

// An unknown pack is refused before the run starts, naming what is registered.
// A silent fallback would let two projects disagree about what their pack means.
func TestUnknownPackIsRefusedAtRunStart(t *testing.T) {
	e, db, ws, model := packTestEnv(t, reveng.Pack)

	bad := ws
	bad.ID = "ws-bad"
	bad.Pack = "nope"
	if err := e.Cfg.Update(func(a *config.App) error {
		a.Projects = append(a.Projects, bad)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	th := store.Thread{ID: "t-bad", ProjectID: bad.ID, Title: "New thread"}
	th.SessionID = th.ID
	if err := db.CreateThread(th); err != nil {
		t.Fatal(err)
	}

	err := e.Send(th.ID, "anything")
	if err == nil {
		t.Fatal("a run on an unknown pack must be refused")
	}
	if !strings.Contains(err.Error(), "unknown pack") || !strings.Contains(err.Error(), "reveng") {
		t.Fatalf("the refusal must name the registered packs, got %v", err)
	}
	if n := len(e.Running()); n != 0 {
		t.Fatalf("a refused run must not occupy the thread: %v", e.Running())
	}
	if model.requests != 0 {
		t.Fatal("a refused run must not call the model")
	}
}

// The workspace's role defaults are the pack's, so "Reset to default" and a
// fresh project both mean this pack.
func TestWorkspaceDefaultsComeFromThePack(t *testing.T) {
	dir := t.TempDir()
	ws := config.DefaultProject(packtest.Pack, "docs", dir)
	if ws.Lead.Prompt != packtest.Pack.Prompts.Lead || ws.Worker.Prompt != packtest.Pack.Prompts.Worker {
		t.Fatal("role prompts are not the pack's")
	}
	if strings.Join(ws.Lead.Tools, ",") != strings.Join(packtest.Pack.Tools.Roles["lead"], ",") {
		t.Fatalf("lead allowlist is not the pack's: %v", ws.Lead.Tools)
	}
	if ws.DynamicScope != packtest.Pack.Authorization {
		t.Fatal("the standing scope is not the pack's authorization")
	}
	if ws.DynamicRole.Prompt != packtest.Pack.Prompts.Dynamic {
		t.Fatal("the dynamic prompt is not the pack's")
	}
}

// The standing goal is the operator's intent for the project. The lead and the
// planner see it; an empty one adds no line at all.
func TestStandingGoalReachesThePrompt(t *testing.T) {
	e, _, ws, _ := packTestEnv(t, reveng.Pack)
	ws.Goal = "understand the driver's IOCTL surface"
	p, err := e.packFor(ws, pack.LaneStatic)
	if err != nil {
		t.Fatal(err)
	}
	rc := runCtx{ws: ws, pack: p}
	parts := strings.Join(e.systemPrompt(rc, ws.Lead, true, nil), "\n")
	if !strings.Contains(parts, "Standing goal: understand the driver's IOCTL surface") {
		t.Fatalf("the lead's prompt does not carry the goal:\n%s", parts)
	}
	proj := plannerProjection(e.DB, ws, 0, "an objective", 1, nil)
	if !strings.Contains(proj, "Standing goal: understand the driver's IOCTL surface") {
		t.Fatalf("the planner's projection does not carry the goal:\n%s", proj)
	}

	ws.Goal = ""
	rc = runCtx{ws: ws, pack: p}
	if parts := strings.Join(e.systemPrompt(rc, ws.Lead, true, nil), "\n"); strings.Contains(parts, "Standing goal") {
		t.Fatalf("an empty goal must add no line:\n%s", parts)
	}
}

// U2: an assumption the operator holds is context for the planner, never a
// claim it can plan a proof on. Mutation: render assumptions as ordinary claims
// and this fails.
func TestPlannerSeesAssumptionsApart(t *testing.T) {
	e, _, ws, _ := packTestEnv(t, reveng.Pack)
	assumed := store.Claim{ProjectID: ws.ID, ThreadID: "t", Claim: "a standard user cannot open the device",
		Confidence: "inferred", Source: "operator", Assumed: "assumed_false", AssumedReason: "the device ACL was not checked"}
	if err := e.DB.AddClaim(&assumed); err != nil {
		t.Fatal(err)
	}
	ordinary := store.Claim{ProjectID: ws.ID, ThreadID: "t", Claim: "the driver creates a control device",
		Confidence: "observed", Source: "decompiler", Address: "0x1", Evidence: "IoCreateDevice(...)"}
	if err := e.DB.AddClaim(&ordinary); err != nil {
		t.Fatal(err)
	}

	proj := plannerProjection(e.DB, ws, 0, "an objective", 1, nil)
	if !strings.Contains(proj, "Assumed, unproven") || !strings.Contains(proj, "assumed_false") {
		t.Fatalf("assumptions need their own block:\n%s", proj)
	}
	if !strings.Contains(proj, "the device ACL was not checked") {
		t.Fatalf("the reason must reach the planner:\n%s", proj)
	}
	// The assumed claim is only in the assumptions block, not in recent claims.
	recent := proj[strings.Index(proj, "Recent claims:"):]
	if strings.Contains(recent, "standard user cannot open") {
		t.Fatalf("an assumed claim leaked into recent claims:\n%s", proj)
	}
}

// An open conflict is planner-visible: the planner should plan its resolution,
// not work around it. Mutation: drop the projection block and this fails.
func TestPlannerSeesOpenConflicts(t *testing.T) {
	e, _, ws, _ := packTestEnv(t, reveng.Pack)
	a := store.Claim{ProjectID: ws.ID, ThreadID: "t", Claim: "the flag is set on load",
		Confidence: "observed", Source: "decompiler", Address: "0x140005730", Evidence: "mov [DAT_140005730], 1"}
	b := store.Claim{ProjectID: ws.ID, ThreadID: "t", Claim: "the flag is cleared on unload",
		Confidence: "observed", Source: "disassembly", Address: "0x140006010", Evidence: "mov [DAT_140006010], 0"}
	for _, f := range []*store.Claim{&a, &b} {
		if err := e.DB.AddClaim(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.DB.AddConflict(&store.Conflict{ProjectID: ws.ID, Subject: "the diagnostic flag", ClaimA: a.ID, ClaimB: b.ID}); err != nil {
		t.Fatal(err)
	}
	proj := plannerProjection(e.DB, ws, 0, "an objective", 1, nil)
	if !strings.Contains(proj, "Open conflicts") || !strings.Contains(proj, "the diagnostic flag") {
		t.Fatalf("the planner must see open conflicts:\n%s", proj)
	}
}

// 5b: an intent is stored when a worker runs and the next planning round can
// see it. Mutation: stop writing the row and the projection loses it.
func TestIntentIsStoredAndPlannedAgainst(t *testing.T) {
	e, _, ws, _ := packTestEnv(t, reveng.Pack)
	rc := runCtx{pack: testPack, ws: ws, thread: store.Thread{ID: "t-intent", ProjectID: ws.ID}, runID: "r1", objectiveID: 3}
	d := &dispatchDeps{rc: rc, app: e.Cfg.Get()}

	// Run one worker: the model endpoint is fake, so this exercises the record
	// path, not the analysis.
	e.runWorker(context.Background(), d, "read the IOCTL router at 0x140001000", []string{"0x140001000"}, "", "planner")

	intents, err := e.DB.Intents(ws.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 || intents[0].Origin != "planner" || intents[0].Status == "open" {
		t.Fatalf("intent not recorded: %+v", intents)
	}
	proj := plannerProjection(e.DB, ws, 3, "an objective", 2, nil)
	if !strings.Contains(proj, "Intents already run") || !strings.Contains(proj, "IOCTL router") {
		t.Fatalf("the planner cannot see what was tried:\n%s", proj)
	}
}
