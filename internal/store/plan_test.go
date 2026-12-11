package store

import (
	"path/filepath"
	"testing"
)

func planDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// The approval gate: draft -> approved/refused is the operator's
// signature. No path skips it, no path skips its order. When the executor
// exists, the only way it ever runs anything is through a plan
// that passed through this gate - so the gate's refusal semantics are the
// authority boundary and get their own test.
func TestPlanLifecycleIsOperatorOrdered(t *testing.T) {
	db := planDB(t)
	p := Procedure{ProjectID: "ws", AssertionID: 1, Title: "probe the pipe", Scope: "local machines only"}
	if err := db.AddProcedure(&p); err != nil {
		t.Fatal(err)
	}
	if p.Status != "draft" {
		t.Fatalf("plans are born draft, got %s", p.Status)
	}

	// Nothing skips the signature: draft cannot jump to executing.
	for _, bad := range []string{"executing", "completed", "bogus"} {
		if err := db.SetProcedureStatus("ws", 1, bad, ""); err == nil {
			t.Fatalf("draft -> %s must be refused (nothing executes without approval)", bad)
		}
	}
	if err := db.SetProcedureStatus("ws", 1, "refused", "the second step goes too far"); err != nil {
		t.Fatalf("refusal must work: %v", err)
	}
	got, _ := db.Procedure("ws", 1)
	if got.Status != "refused" || got.RefuseReason != "the second step goes too far" {
		t.Fatalf("refusal not recorded: %+v", got)
	}
	// Refused is final; the planner files a new draft instead.
	if err := db.SetProcedureStatus("ws", 1, "approved", ""); err == nil {
		t.Fatal("a refused plan cannot be quietly re-approved; re-draft it")
	}

	p2 := Procedure{ProjectID: "ws", AssertionID: 1, Title: "the minimal version"}
	if err := db.AddProcedure(&p2); err != nil {
		t.Fatal(err)
	}
	if err := db.SetProcedureStatus("ws", 2, "approved", ""); err != nil {
		t.Fatalf("approval must work: %v", err)
	}
	if err := db.SetProcedureStatus("ws", 2, "executing", ""); err != nil {
		t.Fatalf("approved -> executing (the engine's transition): %v", err)
	}
	if err := db.SetProcedureStatus("ws", 2, "completed", ""); err != nil {
		t.Fatalf("executing -> completed: %v", err)
	}
	if err := db.SetProcedureStatus("ws", 2, "approved", ""); err == nil {
		t.Fatal("completed is final")
	}
	// The plan round-trips with its steps and hypotheses intact.
	got2, _ := db.Procedure("ws", 2)
	if got2.Title != "the minimal version" || got2.AssertionID != 1 || len(got2.Steps) != 0 {
		t.Fatalf("plan round-trip broken: %+v", got2)
	}
}
