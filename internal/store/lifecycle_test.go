package store

import (
	"strings"
	"testing"
)

// Watch hits, reported remediations, verification history and notes cannot
// be rewritten or removed, by any path that reaches the database.
func TestLifecycleRecordsAreAppendOnly(t *testing.T) {
	db := evDB(t)
	if _, err := db.ImportEvidence(EvSource{ProjectID: "p", Name: "s", Format: "jsonl"}, []EvRecord{rec(`{"a":1}`)}, true, "test"); err != nil {
		t.Fatal(err)
	}
	w, err := db.CreateWatch(Watch{ProjectID: "p", Name: "w", IntervalSec: 60, Indicators: []Indicator{{Name: "i", CommandLike: "x"}}}, true, "operator", "t")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CommitWatchRun(w, WatchRun{Cursor: 1, Hits: []WatchHit{{Indicator: "i", EvidenceID: "ev:s:1"}}, At: 1}); err != nil {
		t.Fatal(err)
	}
	r, err := db.RegisterRemediation(Remediation{ProjectID: "p", Action: "other", Targets: []string{"H"}, PerformedAt: 1, PerformedBy: "x", WindowSec: 60, RegisteredBy: "operator", Criteria: []Criterion{{Expect: "absent", Indicator: Indicator{Name: "i", User: "u"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordVerification(Verification{ProjectID: "p", RemediationID: r.ID, Outcome: "insufficient_evidence", Detail: []byte(`{}`), EvaluatedBy: "t"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddNote(Note{ProjectID: "p", Kind: "annotation", Text: "n", Author: "operator"}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE watch_hits SET evidence_id='ev:s:9'`, `DELETE FROM watch_hits`,
		`UPDATE remediations SET performed_by='someone else'`, `DELETE FROM remediations`,
		`UPDATE verifications SET outcome='verified_remediation_criteria'`, `DELETE FROM verifications`,
		`UPDATE incident_notes SET text='edited'`, `DELETE FROM incident_notes`,
	} {
		if _, err := db.db.Exec(q); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Fatalf("%s: %v", q, err)
		}
	}
}
