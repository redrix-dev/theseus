package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// A database created before 2c keeps every row through the rename. The legacy
// schema is written out here on purpose: this test is the only place that
// should still know the old spelling, and it pins what the migration reads.
func TestLegacyDatabaseMigrates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deck.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	legacy := `
CREATE TABLE threads (id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, title TEXT NOT NULL, session_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE goals (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL, thread_id TEXT NOT NULL, text TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', proof_fact_id INTEGER, created_at INTEGER NOT NULL, answer TEXT NOT NULL DEFAULT '', proof_facts TEXT NOT NULL DEFAULT '[]', repro TEXT NOT NULL DEFAULT '', case_id INTEGER NOT NULL DEFAULT 0);
CREATE TABLE facts (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL, thread_id TEXT NOT NULL, agent TEXT NOT NULL, claim TEXT NOT NULL, confidence TEXT NOT NULL, source TEXT NOT NULL, address TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '', evidence_verified INTEGER NOT NULL DEFAULT 0, derived_from TEXT NOT NULL DEFAULT '[]', created_at INTEGER NOT NULL);
CREATE TABLE cases (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL, thread_id TEXT NOT NULL, run_id TEXT NOT NULL, title TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE coverage (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL, thread_id TEXT NOT NULL, case_id INTEGER NOT NULL DEFAULT 0, agent TEXT NOT NULL, surface TEXT NOT NULL, outcome TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL, case_id INTEGER NOT NULL DEFAULT 0, title TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'informational', status TEXT NOT NULL DEFAULT 'candidate', summary TEXT NOT NULL, fact_ids TEXT NOT NULL DEFAULT '[]', repro TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
INSERT INTO threads(id,workspace_id,title,session_id,created_at,updated_at) VALUES('th','w1','legacy',  '',1,1);
INSERT INTO cases(id,workspace_id,thread_id,run_id,title,created_at) VALUES(1,'w1','th','r1','old objective',1);
INSERT INTO goals(id,workspace_id,thread_id,text,status,proof_fact_id,created_at,answer,proof_facts,repro,case_id) VALUES(1,'w1','th','legacy question','proven',1,1,'an answer','[1]','',1);
INSERT INTO facts(id,workspace_id,thread_id,agent,claim,confidence,source,address,evidence,evidence_verified,derived_from,created_at) VALUES(1,'w1','th','lead','legacy claim','observed','decompiler','0x1','IoCreateDevice(...)',1,'[]',1);
INSERT INTO coverage(id,workspace_id,thread_id,case_id,agent,surface,outcome,note,created_at) VALUES(1,'w1','th',1,'lead','0x1','examined','',1);
INSERT INTO findings(id,workspace_id,case_id,title,severity,status,summary,fact_ids,repro,created_at,updated_at) VALUES(1,'w1',1,'legacy finding','high','candidate','s','[1]','',1,1);
`
	if _, err := raw.Exec(legacy); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(path)
	if err != nil {
		t.Fatalf("opening a legacy database: %v", err)
	}
	defer db.Close()

	questions, err := db.Questions("w1")
	if err != nil {
		t.Fatal(err)
	}
	if len(questions) != 1 {
		t.Fatalf("questions: %+v", questions)
	}
	q := questions[0]
	if q.Text != "legacy question" || q.Status != "proven" || q.Answer != "an answer" || q.ObjectiveID != 1 {
		t.Fatalf("question row lost data: %+v", q)
	}
	if len(q.ProofClaims) != 1 || q.ProofClaims[0] != 1 {
		t.Fatalf("proof claims: %+v", q.ProofClaims)
	}

	claims, err := db.Claims("w1", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != 1 || claims[0].Claim != "legacy claim" || !claims[0].EvidenceVerified || claims[0].ProjectID != "w1" {
		t.Fatalf("claim row lost data: %+v", claims)
	}

	objectives, err := db.Objectives("w1")
	if err != nil {
		t.Fatal(err)
	}
	if len(objectives) != 1 || objectives[0].Title != "old objective" {
		t.Fatalf("objective row lost data: %+v", objectives)
	}

	coverage, err := db.CoverageList("w1")
	if err != nil {
		t.Fatal(err)
	}
	if len(coverage) != 1 || coverage[0].ObjectiveID != 1 || coverage[0].ProjectID != "w1" {
		t.Fatalf("coverage row lost data: %+v", coverage)
	}

	finding, err := db.Assertion("w1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if finding.Title != "legacy finding" || finding.ObjectiveID != 1 || len(finding.ClaimIDs) != 1 {
		t.Fatalf("finding row lost data: %+v", finding)
	}

	// Opening again must be a no-op: the renamed schema is already in place.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := Open(path)
	if err != nil {
		t.Fatalf("reopening a migrated database: %v", err)
	}
	defer db2.Close()
	if claims, err := db2.Claims("w1", ""); err != nil || len(claims) != 1 {
		t.Fatalf("second open: %v %+v", err, claims)
	}
}

// 5a: the procedure and assertion names arrive over the old rows.
func TestLegacyFindingsBecomeAssertions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deck.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	legacy := `
CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL, case_id INTEGER NOT NULL DEFAULT 0, title TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'informational', status TEXT NOT NULL DEFAULT 'candidate', summary TEXT NOT NULL, fact_ids TEXT NOT NULL DEFAULT '[]', repro TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE attack_plans (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL, case_id INTEGER NOT NULL DEFAULT 0, finding_id INTEGER NOT NULL DEFAULT 0, title TEXT NOT NULL, scope TEXT NOT NULL, hypotheses TEXT NOT NULL DEFAULT '[]', steps TEXT NOT NULL DEFAULT '[]', no_go TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft', refuse_reason TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
INSERT INTO findings(id,workspace_id,case_id,title,severity,status,summary,fact_ids,repro,created_at,updated_at) VALUES(1,'w1',1,'old finding','high','candidate','s','[1]','',1,1);
INSERT INTO attack_plans(id,workspace_id,case_id,finding_id,title,scope,hypotheses,steps,no_go,status,refuse_reason,created_at,updated_at) VALUES(1,'w1',1,1,'old plan','scope','[]','[]','','draft','',1,1);
`
	if _, err := raw.Exec(legacy); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatalf("opening a 2c-era database: %v", err)
	}
	defer db.Close()

	a, err := db.Assertion("w1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if a.Title != "old finding" || a.Assessment != "high" || a.ObjectiveID != 1 {
		t.Fatalf("assertion row lost data: %+v", a)
	}
	p, err := db.Procedure("w1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if p.Title != "old plan" || p.AssertionID != 1 || p.ObjectiveID != 1 {
		t.Fatalf("procedure row lost data: %+v", p)
	}
}
