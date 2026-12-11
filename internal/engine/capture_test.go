package engine

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/store"
)

// A declared capture is deterministic substitution of approved rules:
// step N extracts from step M's recorded output and fills its own
// placeholder. Both scripts land in the receipt. The vector planner
// wrote literal placeholders with throw-guards before this existed and
// the run paused on nothing (plan 2, step 4: "device path not
// confirmed yet").
func TestDeclaredCaptureSubstitutesFromRecordedOutput(t *testing.T) {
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

	var gotScript string
	e.plans.stepRun = func(tool, script string) (string, int) {
		gotScript = script
		switch {
		case strings.Contains(script, "QueryDosDevice"):
			return "mapping: \\Device\\CorsairDeviceA1", 0
		case strings.Contains(script, `\Device\`):
			return "probe ran on: " + script, 0
		case strings.Contains(script, "DEVICE-PATH"):
			return "unsubstituted placeholder ran: " + script, 1
		default:
			return "unexpected: " + script, 99
		}
	}
	p := store.Procedure{
		ProjectID: ws.ID, AssertionID: 1, Title: "capture", Status: "draft",
		Steps: []store.ProcedureStep{
			{Description: "enumerate", Script: "QueryDosDevice probe", Tool: "powershell"},
			{Description: "use it", Script: "open DEVICE-PATH and read", Tool: "powershell",
				Placeholder: "DEVICE-PATH", FromStep: 0, Capture: `(\\Device\\[A-Za-z0-9]+)`},
		},
	}
	if err := db.AddProcedure(&p); err != nil {
		t.Fatal(err)
	}
	db.SetProcedureStatus(ws.ID, 1, "approved", "")
	if err := e.ExecuteProcedure(ws, 1); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		got, _ := db.Procedure(ws.ID, 1)
		return got.Status == "completed"
	})
	runs, _ := db.PlanRuns(1)
	if len(runs) != 2 {
		t.Fatalf("both steps must run: %+v", runs)
	}
	second := runs[1]
	if !strings.Contains(second.ScriptRun, `\Device\CorsairDeviceA1`) {
		t.Fatalf("the runner must receive the substituted script, got %q", gotScript)
	}
	if strings.Contains(second.ScriptRun, "DEVICE-PATH") {
		t.Fatalf("the placeholder must be gone after substitution: %q", second.ScriptRun)
	}
	if !strings.Contains(second.Script, "DEVICE-PATH") {
		t.Fatalf("the receipt must keep the approved template: %q", second.Script)
	}
}
