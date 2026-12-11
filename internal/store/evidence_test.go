package store

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func evDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "deck.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func rec(raw string) EvRecord {
	return EvRecord{RawRef: "line 1", Raw: raw, SHA256: RecordSHA256([]byte(raw)), Host: "WS01", TimeConfidence: "absent"}
}

// Original evidence and the journal cannot be rewritten through SQL: the
// triggers refuse UPDATE and DELETE, whatever code issues them.
func TestEvidenceAndJournalAreImmutable(t *testing.T) {
	db := evDB(t)
	if _, err := db.ImportEvidence(EvSource{ProjectID: "p", Name: "s1", Format: "jsonl"}, []EvRecord{rec(`{"a":1}`)}, true, "operator"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE ev_records SET raw='{"a":2}'`,
		`DELETE FROM ev_records`,
		`UPDATE incident_journal SET reason='rewritten'`,
		`DELETE FROM incident_journal`,
	} {
		if _, err := db.db.Exec(q); err == nil {
			t.Fatalf("%s succeeded; evidence and history must be immutable", q)
		}
	}
	r, err := db.EvRecord("p", "ev:s1:1")
	if err != nil || r.Raw != `{"a":1}` || !RecordIntact(r) {
		t.Fatalf("record changed: %+v %v", r, err)
	}
	// RecordIntact is the check for edits made outside the harness.
	r.Raw = `{"a":2}`
	if RecordIntact(r) {
		t.Fatal("a changed raw record still reports intact")
	}
}

// An import is one transaction: a failure part-way leaves no source, no
// records, no grant and no journal entry behind.
func TestImportIsAtomic(t *testing.T) {
	db := evDB(t)
	if _, err := db.ImportEvidence(EvSource{ProjectID: "p", Name: "s1", Format: "jsonl"}, []EvRecord{rec(`{"a":1}`)}, true, "operator"); err != nil {
		t.Fatal(err)
	}
	before, _ := db.Journal("p")
	// Same name: the source insert fails, after nothing else has been written.
	if _, err := db.ImportEvidence(EvSource{ProjectID: "p", Name: "s1", Format: "jsonl"}, []EvRecord{rec(`{"b":1}`)}, true, "operator"); err == nil {
		t.Fatal("a duplicate source name was accepted")
	}
	// Force a failure on the second record of an import, after the source row
	// and the first record were written inside the transaction.
	if _, err := db.db.Exec(`CREATE TRIGGER test_boom BEFORE INSERT ON ev_records WHEN NEW.raw = 'BOOM' BEGIN SELECT RAISE(ABORT, 'boom'); END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ImportEvidence(EvSource{ProjectID: "p", Name: "s2", Format: "jsonl"}, []EvRecord{rec(`{"c":1}`), rec("BOOM")}, true, "operator"); err == nil {
		t.Fatal("the forced failure did not surface")
	}
	srcs, _ := db.EvSources("p")
	if len(srcs) != 1 {
		t.Fatalf("a failed import left a source behind: %+v", srcs)
	}
	var n int
	_ = db.db.QueryRow(`SELECT COUNT(*) FROM ev_records`).Scan(&n)
	if n != 1 {
		t.Fatalf("a failed import left %d records (want the 1 from s1)", n)
	}
	after, _ := db.Journal("p")
	if len(after) != len(before) {
		t.Fatalf("a failed import was journaled: %d -> %d entries", len(before), len(after))
	}
	in, _ := db.Incident("p")
	if strings.Join(in.Scope.Sources, ",") != "s1" {
		t.Fatalf("a failed import granted its source: %v", in.Scope.Sources)
	}
}

// A duplicate raw record is not stored twice; it names the record that holds it.
func TestDuplicateRecordsAreReportedNotStored(t *testing.T) {
	db := evDB(t)
	res, err := db.ImportEvidence(EvSource{ProjectID: "p", Name: "s1", Format: "jsonl"}, []EvRecord{rec(`{"a":1}`), rec(`{"a":1}`)}, false, "operator")
	if err != nil {
		t.Fatal(err)
	}
	if res.Source.Records != 1 || len(res.Duplicates) != 1 || !strings.Contains(res.Duplicates[0], "ev:s1:1") {
		t.Fatalf("result: %+v", res)
	}
	if res.Granted {
		t.Fatal("grant=false granted the source")
	}
}

func addEvent(t *testing.T, db *DB, agent, kind string, payload any) {
	t.Helper()
	b, _ := json.Marshal(payload)
	if err := db.AddEvent(&Event{ThreadID: "th", RunID: "r", Agent: agent, Kind: kind, Payload: b}); err != nil {
		t.Fatal(err)
	}
}

// The verification corpus holds acquisitions only. A quote planted in an
// error result, or re-printed by the harness's own kb_list, or written by a
// worker in its summary, must not count as a receipt.
func TestCorpusExcludesErrorsAndHarnessOutput(t *testing.T) {
	db := evDB(t)
	addEvent(t, db, "lead", "tool_use", map[string]any{"id": "c1", "name": "mcp__ghidra__get_disassembly"})
	addEvent(t, db, "lead", "tool_result", map[string]any{"id": "c1", "text": "MOV EAX, 1"})
	addEvent(t, db, "lead", "tool_use", map[string]any{"id": "c2", "name": "mcp__ghidra__get_function_info"})
	addEvent(t, db, "lead", "tool_result", map[string]any{"id": "c2", "is_error": true, "text": "no function named PLANTED-IN-ERROR"})
	addEvent(t, db, "lead", "tool_use", map[string]any{"id": "c3", "name": "kb_list"})
	// Agents run in parallel: a worker's call with the same id can land
	// between the lead's call and the lead's result.
	addEvent(t, db, "worker-2", "tool_use", map[string]any{"id": "c3", "name": "mcp__ghidra__list_functions"})
	addEvent(t, db, "lead", "tool_result", map[string]any{"id": "c3", "text": "claim 1: evidence PLANTED-IN-KB-LIST"})
	addEvent(t, db, "lead", "tool_use", map[string]any{"id": "c4", "name": "dispatch_worker"})
	addEvent(t, db, "lead", "tool_result", map[string]any{"id": "c4", "text": "worker says PLANTED-IN-SUMMARY"})
	// A worker reusing the lead's call id must not inherit the lead's tool name.
	addEvent(t, db, "worker-1", "tool_use", map[string]any{"id": "c3", "name": "mcp__ghidra__get_pseudocode"})
	addEvent(t, db, "worker-1", "tool_result", map[string]any{"id": "c3", "text": "return 0;"})

	corpus, err := db.ToolResultTexts("th")
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, r := range corpus {
		all = append(all, r.Text)
	}
	joined := strings.Join(all, "\n")
	for _, bad := range []string{"PLANTED-IN-ERROR", "PLANTED-IN-KB-LIST", "PLANTED-IN-SUMMARY"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("corpus contains %s: %q", bad, joined)
		}
	}
	if !strings.Contains(joined, "MOV EAX, 1") || !strings.Contains(joined, "return 0;") {
		t.Fatalf("acquisitions missing from corpus: %q", joined)
	}
}

// Mode and scope changes need a reason and are journaled with before/after.
func TestIncidentTransitionsAreJournaled(t *testing.T) {
	db := evDB(t)
	if _, err := db.SetIncidentMode("p", "handoff", "operator", "", nil); err == nil {
		t.Fatal("a mode change without a reason was accepted")
	}
	if _, err := db.SetIncidentMode("p", "contain", "operator", "x", nil); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	if _, err := db.SetIncidentMode("p", "handoff", "operator", "report ready", []string{"ev:s1:1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetIncidentScope("p", Scope{Hosts: []string{"WS01", "ws01", " "}}, "operator", "narrow"); err != nil {
		t.Fatal(err)
	}
	in, _ := db.Incident("p")
	if in.Mode != "handoff" || len(in.Scope.Hosts) != 1 {
		t.Fatalf("incident: %+v", in)
	}
	j, _ := db.Journal("p")
	kinds := []string{}
	for _, e := range j {
		kinds = append(kinds, e.Kind)
	}
	if strings.Join(kinds, ",") != "incident,mode,scope" {
		t.Fatalf("journal kinds: %v", kinds)
	}
	if j[1].From != "investigate" || j[1].To != "handoff" || j[1].Evidence[0] != "ev:s1:1" {
		t.Fatalf("mode entry: %+v", j[1])
	}
}
