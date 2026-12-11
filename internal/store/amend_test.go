package store

import (
	"path/filepath"
	"strings"
	"testing"
)

// The operator's amendment scenario, verbatim: plan a b c d e f g, a-d
// execute, d's output reshapes the tail, e f g get rewritten. Executed
// steps are immutable history (refused with a pointer to the report, not
// a deletion); pending steps rewrite, insert and delete freely; every
// amendment snapshots the prior shape into the revision chain, and the
// appendix renders the pivot history.
func TestAmendPlanRewritesPendingTailOnly(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	step := func(desc string) ProcedureStep {
		return ProcedureStep{Description: desc, Script: "script-" + desc, Tool: "powershell"}
	}
	orig := []ProcedureStep{step("a"), step("b"), step("c"), step("d"), step("e"), step("f"), step("g")}
	p := Procedure{ProjectID: "ws", AssertionID: 1, Title: "t", Status: "approved", Steps: orig}
	if err := db.AddProcedure(&p); err != nil {
		t.Fatal(err)
	}
	// Steps a through d execute.
	for i := 0; i < 4; i++ {
		if err := db.AddPlanRun(&PlanRun{ProjectID: "ws", PlanID: 1, StepIndex: i, Description: orig[i].Description, Script: orig[i].Script, Output: "ok", ExitCode: 0}); err != nil {
			t.Fatal(err)
		}
	}

	// The pivot: d's output changes the tail's shape. e f g are rewritten
	// and one new step grows out of what d revealed.
	tail := []ProcedureStep{step("a"), step("b"), step("c"), step("d"), step("e-probe-BAR0"), step("h-chase-d")}
	tail[4].Script = "script-e-probe-BAR0"
	if err := db.AmendProcedure("ws", 1, tail, "d showed the FED80300 range is not reachable here; e rewritten to BAR0 and f/g replaced by h"); err != nil {
		t.Fatalf("rewriting the pending tail must work: %v", err)
	}
	got, _ := db.Procedure("ws", 1)
	if len(got.Steps) != 6 || got.Steps[4].Description != "e-probe-BAR0" || got.Steps[5].Description != "h-chase-d" {
		t.Fatalf("amendment not applied: %+v", got.Steps)
	}
	revs, _ := db.PlanRevisions(1)
	if len(revs) != 1 || len(revs[0].Steps) != 7 || !strings.Contains(revs[0].Reason, "FED80300") {
		t.Fatalf("the prior shape must be snapshotted with its reason: %+v", revs)
	}

	// History is immutable: removing an executed step is refused.
	dropD := append([]ProcedureStep{}, tail[:3]...)
	dropD = append(dropD, tail[4:]...)
	if err := db.AmendProcedure("ws", 1, dropD, "remove d"); err == nil || !strings.Contains(err.Error(), "history") {
		t.Fatalf("removing an executed step must be refused as history: %v", err)
	}
	// Changing an executed step is refused.
	changed := append([]ProcedureStep{}, tail...)
	changed[0].Script = "script-a-prime"
	if err := db.AmendProcedure("ws", 1, changed, "touch a"); err == nil || !strings.Contains(err.Error(), `"a"`) {
		t.Fatalf("modifying an executed step must name it: %v", err)
	}
	// Reordering an executed step before another executed step is refused.
	swapped := append([]ProcedureStep{}, tail...)
	swapped[0], swapped[1] = swapped[1], swapped[0]
	if err := db.AmendProcedure("ws", 1, swapped, "swap a and b"); err == nil {
		t.Fatal("reordering executed steps must be refused")
	}
	// A second legitimate amendment appends to the chain.
	again := append([]ProcedureStep{}, tail...)
	again = append(again, step("i-wrap-up"))
	if err := db.AmendProcedure("ws", 1, again, "h's output settles it; wrap up"); err != nil {
		t.Fatalf("the second amendment must apply: %v", err)
	}
	revs, _ = db.PlanRevisions(1)
	if len(revs) != 2 {
		t.Fatalf("the revision chain grows: %d", len(revs))
	}
}
