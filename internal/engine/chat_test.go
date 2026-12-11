package engine

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/tool"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/store"
)

func chatTestEnv(t *testing.T) (*Engine, *store.DB, config.Project) {
	t.Helper()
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
	ws := config.DefaultProject(reveng.Pack, "t", dir)
	if err := cfg.Update(func(a *config.App) error { a.Projects = []config.Project{ws}; return nil }); err != nil {
		t.Fatal(err)
	}
	e := New(cfg, db, dir, testPacks)
	t.Cleanup(func() { go e.Bus.Subscribe("") })
	return e, db, ws
}

func callToolResult(t *testing.T, tl tool.CoreTool, args string) (string, bool) {
	t.Helper()
	res, err := tl.Call(context.Background(), json.RawMessage(args), &tool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	return b.String(), res.IsError
}

// The chat lane end to end: a scripted model on an execution thread probes
// with run_step, records the probe's output as a dynamic claim, and the
// receipts path verifies the quote in code — because the probe's output
// landed in the thread's recorded tool output through the real loop.
// The system prompt carries the standing scope and the plan seed; the
// request carries exactly the fixed tool assembly.
func TestChatThreadRunsProbesAndVerifiesReceipts(t *testing.T) {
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

	e := New(cfg, db, dir, testPacks)
	e.plans.stepRun = func(toolName, script string) (string, int) {
		if script != "whoami" {
			return "unexpected script: " + script, 99
		}
		return "DESKBOX\\cody", 0
	}
	p := store.Procedure{ProjectID: ws.ID, AssertionID: 1, Title: "probe the shell", Status: "approved",
		Steps: []store.ProcedureStep{{Description: "identify the shell user", Script: "whoami", Tool: "cmd"}}}
	if err := db.AddProcedure(&p); err != nil {
		t.Fatal(err)
	}
	th := store.Thread{ID: "t-exec", ProjectID: ws.ID, Title: "New thread", Kind: "execution", PlanID: p.ID}
	th.SessionID = th.ID
	if err := db.CreateThread(th); err != nil {
		t.Fatal(err)
	}
	events, unsub := e.Bus.Subscribe(th.ID)
	defer unsub()
	if err := e.Send(th.ID, "validate the shell user"); err != nil {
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
			t.Fatalf("chat run did not finish; model saw %v", model.seen)
		}
	}
	if end["reason"] != "completed" {
		t.Fatalf("chat run ended %v; model saw %v", end, model.seen)
	}

	// The probe mirrored into the plan's run records.
	runs, _ := db.PlanRuns(p.ID)
	if len(runs) != 1 || runs[0].Origin != "thread" || runs[0].Script != "whoami" {
		t.Fatalf("probe must mirror into the plan run records: %+v", runs)
	}

	// The receipts corpus: the probe's output is a recorded tool_result on
	// the thread (runAgent's recording, through the real loop).
	texts, err := db.ToolResultTexts(th.ID)
	if err != nil {
		t.Fatal(err)
	}
	inCorpus := false
	for _, s := range texts {
		if strings.Contains(s.Text, "DESKBOX\\cody") {
			inCorpus = true
		}
	}
	if !inCorpus {
		t.Fatalf("probe output must land in the thread's receipts corpus: %v", texts)
	}

	// The claim quoting the probe output EXACTLY machine-verifies.
	claims, _ := db.Claims(ws.ID, "")
	if len(claims) != 1 || claims[0].Source != "dynamic" || !claims[0].EvidenceVerified {
		t.Fatalf("the dynamic claim must verify against the probe receipt: %+v", claims)
	}

	// The system prompt carried the standing scope and the plan seed; the
	// request carried exactly the fixed tool assembly.
	calls, _ := db.Calls(ws.ID, th.ID)
	full, _ := db.Call(calls[len(calls)-1].ID)
	var req struct {
		System []string `json:"system"`
		Tools  []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(full.Request, &req); err != nil {
		t.Fatal(err)
	}
	sys := strings.Join(req.System, "\n")
	if !strings.Contains(sys, "Standing scope") || !strings.Contains(sys, "execution of plan") {
		t.Fatalf("the chat system prompt must carry the standing scope and the plan seed:\n%.400s", sys)
	}
	var names []string
	for _, tl := range req.Tools {
		names = append(names, tl.Name)
	}
	want := map[string]bool{"kb_record_claim": true, "kb_list": true, "kb_record_coverage": true, "run_step": true, "plan_emit": true}
	if len(names) != len(want) {
		t.Fatalf("the request must carry exactly the fixed assembly, got %v", names)
	}
	for _, n := range names {
		if !want[n] {
			t.Fatalf("tool %q leaked into an execution thread's request", n)
		}
	}
}

func toolNames(ts []tool.CoreTool) map[string]bool {
	m := map[string]bool{}
	for _, t := range ts {
		m[t.Name()] = true
	}
	return m
}

// run_step on an execution thread: the probe output lands as a recorded
// tool_result on the thread (the receipts corpus) AND is mirrored into the
// plan's run records with origin "thread", so the run log holds every probe.
func TestRunStepMirrorsIntoPlanRecords(t *testing.T) {
	e, db, ws := chatTestEnv(t)
	p := store.Procedure{ProjectID: ws.ID, AssertionID: 1, Title: "plan", Status: "approved",
		Steps: []store.ProcedureStep{{Description: "courier step", Script: "echo one", Tool: "cmd"}}}
	if err := db.AddProcedure(&p); err != nil {
		t.Fatal(err)
	}
	e.plans.stepRun = func(toolName, script string) (string, int) {
		if script != "whoami" {
			return "unexpected script: " + script, 99
		}
		return "DESKBOX\\cody", 0
	}
	th := store.Thread{ID: "thread-exec", ProjectID: ws.ID, Kind: "execution", PlanID: p.ID}
	rc := runCtx{pack: testPack, ws: ws, thread: th, runID: "r1", planID: p.ID}

	res := e.runStepTool(rc)
	out, isErr := callToolResult(t, res, `{"description":"current user","tool":"cmd","script":"whoami"}`)
	if isErr {
		t.Fatalf("run_step failed: %s", out)
	}
	if !strings.Contains(out, "DESKBOX\\cody") {
		t.Fatalf("the probe output must reach the model: %q", out)
	}

	// Mirrored into the plan's run records, marked as a thread probe.
	runs, err := db.PlanRuns(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 {
		t.Fatalf("the probe must be mirrored into the plan run records: %+v", runs)
	}
	if runs[0].Origin != "thread" || runs[0].Script != "whoami" || runs[0].ExitCode != 0 || runs[0].Output != "DESKBOX\\cody" {
		t.Fatalf("the mirror must carry origin, exact script, output and exit: %+v", runs[0])
	}

	// The receipts corpus and the probe mirror are proven end to end in
	// TestChatThreadRunsProbesAndVerifiesReceipts (through the real loop).

	// An unsupported interpreter is refused before anything runs.
	if _, isErr := callToolResult(t, res, `{"description":"x","tool":"browser","script":"alert(1)"}`); !isErr {
		t.Fatal("an unsupported tool must be refused, not run")
	}
	runs, _ = db.PlanRuns(p.ID)
	if len(runs) != 1 {
		t.Fatal("a refused probe must not reach the run records")
	}
}

// The amendment machinery must not be bound by chat probes: an execution
// thread's run_step receipts sit in the plan's run log, but rewriting the
// pending tail cannot be forced to restate them. Courier steps stay
// immutable history (removing one is refused).
func TestThreadProbesDoNotBindPlanAmendments(t *testing.T) {
	e, db, ws := chatTestEnv(t)
	_ = e
	p := store.Procedure{ProjectID: ws.ID, AssertionID: 1, Title: "plan", Status: "approved",
		Steps: []store.ProcedureStep{
			{Description: "executed courier step", Script: "echo one", Tool: "cmd"},
			{Description: "pending step", Script: "echo two", Tool: "cmd"},
		}}
	if err := db.AddProcedure(&p); err != nil {
		t.Fatal(err)
	}
	// One executed courier step, one thread-run probe.
	if err := db.AddPlanRun(&store.PlanRun{ProjectID: ws.ID, PlanID: p.ID, StepIndex: 0,
		Description: "executed courier step", Script: "echo one", Origin: "courier"}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddPlanRun(&store.PlanRun{ProjectID: ws.ID, PlanID: p.ID, StepIndex: 1,
		Description: "chat probe", Script: "whoami", Origin: "thread"}); err != nil {
		t.Fatal(err)
	}

	// Amending WITHOUT restating the chat probe succeeds.
	next := []store.ProcedureStep{
		{Description: "executed courier step", Script: "echo one", Tool: "cmd"},
		{Description: "new pending direction", Script: "net user", Tool: "cmd"},
	}
	if err := db.AmendProcedure(ws.ID, p.ID, next, "pivot: the probe answered the pending step"); err != nil {
		t.Fatalf("thread-run probes must not bind the amendment: %v", err)
	}
	got, _ := db.Procedure(ws.ID, p.ID)
	if len(got.Steps) != 2 || got.Steps[1].Script != "net user" {
		t.Fatalf("the pending tail must be rewritten: %+v", got.Steps)
	}
	revs, _ := db.PlanRevisions(p.ID)
	if len(revs) != 1 || revs[0].Reason != "pivot: the probe answered the pending step" {
		t.Fatalf("the amendment must snapshot the prior shape with its reason: %+v", revs)
	}

	// The executed COURIER step is still immutable history.
	bad := []store.ProcedureStep{{Description: "new pending direction", Script: "net user", Tool: "cmd"}}
	if err := db.AmendProcedure(ws.ID, p.ID, bad, "try to erase history"); err == nil {
		t.Fatal("removing an executed courier step must be refused")
	}
}

// The chat lanes have a FIXED tool assembly: the KB trio plus run_step (and
// plan_emit only when the thread carries a plan). The project allowlist,
// dispatch_worker and the MCP tools never leak in, however they are
// configured.
func TestChatToolsetIsFixed(t *testing.T) {
	e, _, ws := chatTestEnv(t)
	ws.Lead.Tools = []string{"dispatch_worker", "mcp__ghidra__get_pseudocode", "Bash"}
	ws.MaxWorkers = 4

	rc := runCtx{pack: testPack, ws: ws, thread: store.Thread{ID: "thread-dyn", ProjectID: ws.ID, Kind: "dynamic"}, runID: "r1"}
	names := toolNames(e.chatTools(rc))
	want := map[string]bool{"kb_record_claim": true, "kb_list": true, "kb_record_coverage": true, "run_step": true}
	if len(names) != len(want) {
		t.Fatalf("a dynamic thread's tools are the fixed assembly, got %v", names)
	}
	for n := range names {
		if !want[n] {
			t.Fatalf("tool %q must never appear on a dynamic thread", n)
		}
	}

	// An execution thread gains plan_emit and nothing else.
	rc.planID = 7
	names = toolNames(e.chatTools(rc))
	if len(names) != len(want)+1 {
		t.Fatalf("an execution thread adds plan_emit only, got %v", names)
	}
	if !names["plan_emit"] {
		t.Fatalf("an execution thread must carry plan_emit: %v", names)
	}
}

// The third door: an execution thread opens from a finding with an
// executable plan, and refuses without one (a draft was never signed;
// refused and aborted are final).
func TestOpenExecutionThreadNeedsAnApprovedPlan(t *testing.T) {
	e, db, ws := chatTestEnv(t)
	f := store.Assertion{ProjectID: ws.ID, Title: "raw port I/O", Assessment: "high", Status: "candidate", Summary: "s"}
	if err := db.AddAssertion(&f); err != nil {
		t.Fatal(err)
	}
	if _, err := e.OpenExecutionThread(ws, f.ID); err == nil {
		t.Fatal("a finding with no plan must refuse the execution door")
	}
	draft := store.Procedure{ProjectID: ws.ID, AssertionID: f.ID, Title: "plan", Status: "draft"}
	if err := db.AddProcedure(&draft); err != nil {
		t.Fatal(err)
	}
	if _, err := e.OpenExecutionThread(ws, f.ID); err == nil {
		t.Fatal("a DRAFT plan was never approved; the execution door must refuse it")
	}
	approved := store.Procedure{ProjectID: ws.ID, AssertionID: f.ID, Title: "plan v2", Status: "approved"}
	if err := db.AddProcedure(&approved); err != nil {
		t.Fatal(err)
	}
	th, err := e.OpenExecutionThread(ws, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if th.Kind != "execution" || th.PlanID != approved.ID {
		t.Fatalf("the thread must bind the newest approved plan: %+v", th)
	}
	// A refused plan never qualifies, even when it is the newest.
	refused := store.Procedure{ProjectID: ws.ID, AssertionID: f.ID, Title: "plan v3", Status: "refused"}
	if err := db.AddProcedure(&refused); err != nil {
		t.Fatal(err)
	}
	th, err = e.OpenExecutionThread(ws, f.ID)
	if err != nil || th.PlanID != approved.ID {
		t.Fatalf("a refused plan must not take over: thread %+v, err %v", th, err)
	}
}

// plan_emit goes through the same amendment machinery: a chat amendment that
// touches an executed courier step is refused with the step named.
func TestPlanEmitRefusesHistoryRewrites(t *testing.T) {
	e, db, ws := chatTestEnv(t)
	p := store.Procedure{ProjectID: ws.ID, AssertionID: 1, Title: "plan", Status: "approved",
		Steps: []store.ProcedureStep{{Description: "executed step", Script: "echo one", Tool: "cmd"}}}
	if err := db.AddProcedure(&p); err != nil {
		t.Fatal(err)
	}
	if err := db.AddPlanRun(&store.PlanRun{ProjectID: ws.ID, PlanID: p.ID, StepIndex: 0,
		Description: "executed step", Script: "echo one", Origin: "courier"}); err != nil {
		t.Fatal(err)
	}
	th := store.Thread{ID: "thread-exec", ProjectID: ws.ID, Kind: "execution", PlanID: p.ID}
	rc := runCtx{pack: testPack, ws: ws, thread: th, runID: "r1", planID: p.ID}
	emit := e.planEmitTool(rc)

	out, isErr := callToolResult(t, emit, `{"reason":"erase the record","steps":[{"description":"rewritten history","script":"echo other","tool":"cmd"}]}`)
	if !isErr {
		t.Fatalf("rewriting an executed step must be refused, got: %s", out)
	}
	if !strings.Contains(out, "executed step") {
		t.Fatalf("the refusal must name the step: %s", out)
	}

	ok, isErr := callToolResult(t, emit, `{"reason":"the first probe settled it; widen next","steps":[`+
		`{"description":"executed step","script":"echo one","tool":"cmd"},`+
		`{"description":"second pass","script":"net user","tool":"cmd"}]}`)
	if isErr {
		t.Fatalf("a valid amendment must pass: %s", ok)
	}
	if !strings.Contains(ok, "plan 1 amended") {
		t.Fatalf("unexpected result: %s", ok)
	}
}
