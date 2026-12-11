package engine

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/store"
)

// The courier's contract, exercised with an injected runner:
//  1. Only an APPROVED plan executes - the store transition is the gate.
//  2. Steps run verbatim, in order, recorded with their exact script.
//  3. A failed step pauses the run (status stays executing); Resume
//     continues PAST it; Abort is final.
//  4. Step outputs land as recorded tool results on the plan's synthetic
//     thread, so dynamic claims citing them machine-verify through the
//     existing receipts path.
func TestExecutorIsACourier(t *testing.T) {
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

	p := store.Procedure{
		ProjectID: ws.ID, AssertionID: 1, Title: "probe", Status: "draft",
		Steps: []store.ProcedureStep{
			{Description: "first", Script: "echo one", Tool: "cmd"},
			{Description: "second", Script: "boom", Tool: "cmd"},
			{Description: "third", Script: "echo three", Tool: "cmd"},
		},
	}
	if err := db.AddProcedure(&p); err != nil {
		t.Fatal(err)
	}

	// The gate: a draft plan refuses to execute.
	if err := e.ExecuteProcedure(ws, 1); err == nil {
		t.Fatal("a draft plan must not execute - the approval signature is the gate")
	}

	// Approve, then run with a scripted courier.
	if err := db.SetProcedureStatus(ws.ID, 1, "approved", ""); err != nil {
		t.Fatal(err)
	}
	e.plans.stepRun = func(tool, script string) (string, int) {
		switch script {
		case "echo one":
			return "one", 0
		case "boom":
			return "it exploded", 1
		case "echo three":
			return "three", 0
		default:
			return "unexpected script: " + script, 99
		}
	}
	if err := e.ExecuteProcedure(ws, 1); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		runs, _ := db.PlanRuns(1)
		return len(runs) >= 2
	})
	runs, _ := db.PlanRuns(1)
	if len(runs) != 2 {
		t.Fatalf("the run must pause at the failed step, recorded: %+v", runs)
	}
	if runs[0].Script != "echo one" || runs[0].ExitCode != 0 || runs[1].ExitCode != 1 || runs[1].Output != "it exploded" {
		t.Fatalf("runs must carry the exact script, output and exit: %+v", runs)
	}
	got, _ := db.Procedure(ws.ID, 1)
	if got.Status != "executing" {
		t.Fatalf("a paused run stays executing, got %s", got.Status)
	}
	// A courier runs VERBATIM: a script that was never approved never runs.
	if runs[1].Script != "boom" {
		t.Fatalf("the courier must record the approved text unchanged: %q", runs[1].Script)
	}

	// Resume continues PAST the failed step.
	if err := e.ResumeProcedure(ws, 1); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		got, _ := db.Procedure(ws.ID, 1)
		return got.Status == "completed"
	})
	runs, _ = db.PlanRuns(1)
	if len(runs) != 3 || runs[2].Script != "echo three" {
		t.Fatalf("resume must continue past the failed step: %+v", runs)
	}

	// The receipts corpus: the step outputs are recorded tool results on
	// the plan's synthetic thread and machine-verify through the normal
	// path.
	texts, err := db.ToolResultTexts(PlanThread(1))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range texts {
		if s.Text == "one" {
			found = true
		}
	}
	if !found {
		t.Fatalf("step output must land in the receipts corpus: %v", texts)
	}

	// Finality: an approved-but-never-started plan is refused (the
	// operator's cancel), and a refused plan cannot resume.
	p2 := store.Procedure{ProjectID: ws.ID, AssertionID: 1, Title: "second", Status: "draft"}
	if err := db.AddProcedure(&p2); err != nil {
		t.Fatal(err)
	}
	db.SetProcedureStatus(ws.ID, 2, "approved", "")
	if err := db.SetProcedureStatus(ws.ID, 2, "refused", "cancel before start"); err != nil {
		t.Fatal(err)
	}
	if err := e.ResumeProcedure(ws, 2); err == nil {
		t.Fatal("a refused plan cannot resume")
	}
	if err := e.AbortProcedure(ws, 2); err == nil {
		t.Fatal("abort only exists mid-flight; refused is already final")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition never met")
}

// The first live run died to quoting: a C# here-string with embedded
// double quotes, eaten by the powershell -Command wrapper. The file-based
// courier must survive exactly that: the approved text is written
// byte-exact and run as a file, so quotes and here-strings parse intact.
func TestDefaultRunnerPreservesQuotesVerbatim(t *testing.T) {
	if runtime.GOOS == "windows" && !commandExists("sh") {
		t.Skip("no sh on this box; the windows path runs .cmd files the same way")
	}
	script := "msg='a string with \"embedded\" quotes'\nprintf '%s\\n' \"$msg\""
	out, code := defaultStepRunner("sh", script)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if !strings.Contains(out, `a string with "embedded" quotes`) {
		t.Fatalf("quotes were mangled in transit: %q", out)
	}
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
