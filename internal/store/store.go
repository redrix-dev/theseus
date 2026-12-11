// Package store is the SQLite database: threads, their event log, the
// knowledge base (questions, claims, coverage), findings, procedures and the
// record of every LLM call.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS threads (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  title TEXT NOT NULL,
  session_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'static',
  plan_id INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  thread_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  agent TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS events_thread ON events(thread_id, id);
CREATE TABLE IF NOT EXISTS questions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  thread_id TEXT NOT NULL,
  text TEXT NOT NULL,
  condition TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  proof_claim_id INTEGER,
  proof_policy TEXT NOT NULL DEFAULT '',
  proof_evidence TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS claims (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  thread_id TEXT NOT NULL,
  agent TEXT NOT NULL,
  claim TEXT NOT NULL,
  confidence TEXT NOT NULL,
  source TEXT NOT NULL,
  address TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '',
  qualifier TEXT NOT NULL DEFAULT '{}',
  evidence_verified INTEGER NOT NULL DEFAULT 0,
  evidence_kind TEXT NOT NULL DEFAULT '',
  receipt_id INTEGER NOT NULL DEFAULT 0,
  supersedes TEXT NOT NULL DEFAULT '[]',
  supersede_reason TEXT NOT NULL DEFAULT '',
  derived_from TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS claims_ws ON claims(project_id, id);
CREATE TABLE IF NOT EXISTS conflicts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  claim_a INTEGER NOT NULL,
  claim_b INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  resolution TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  resolved_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS conflicts_ws ON conflicts(project_id, id);
CREATE TABLE IF NOT EXISTS claim_artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  claim_id INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL DEFAULT '',
  media_type TEXT NOT NULL DEFAULT '',
  origin TEXT NOT NULL DEFAULT 'upload',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS artifacts_claim ON claim_artifacts(claim_id, id);
CREATE TABLE IF NOT EXISTS intents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  objective_id INTEGER NOT NULL DEFAULT 0,
  thread_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  question_id INTEGER NOT NULL DEFAULT 0,
  agent TEXT NOT NULL,
  text TEXT NOT NULL,
  origin TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS intents_objective ON intents(project_id, objective_id, id);
CREATE TABLE IF NOT EXISTS objectives (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  thread_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  title TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS objectives_ws ON objectives(project_id, id);
CREATE TABLE IF NOT EXISTS assertions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  objective_id INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL,
  assessment TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'candidate',
  summary TEXT NOT NULL,
  claim_ids TEXT NOT NULL DEFAULT '[]',
  repro TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS assertions_ws ON assertions(project_id, id);
CREATE TABLE IF NOT EXISTS procedures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  objective_id INTEGER NOT NULL DEFAULT 0,
  assertion_id INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL,
  scope TEXT NOT NULL,
  hypotheses TEXT NOT NULL DEFAULT '[]',
  steps TEXT NOT NULL DEFAULT '[]',
  no_go TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft',
  refuse_reason TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS procedures_ws ON procedures(project_id, id);
CREATE TABLE IF NOT EXISTS plan_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  plan_id INTEGER NOT NULL,
  step_index INTEGER NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  script TEXT NOT NULL,
  script_run TEXT NOT NULL DEFAULT '',
  output TEXT NOT NULL DEFAULT '',
  exit_code INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS plan_runs_plan ON plan_runs(plan_id, id);
CREATE TABLE IF NOT EXISTS plan_revisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  plan_id INTEGER NOT NULL,
  steps TEXT NOT NULL DEFAULT '[]',
  reason TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS plan_revisions_plan ON plan_revisions(plan_id, id);
CREATE TABLE IF NOT EXISTS coverage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  thread_id TEXT NOT NULL,
  objective_id INTEGER NOT NULL DEFAULT 0,
  agent TEXT NOT NULL,
  surface TEXT NOT NULL,
  outcome TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS coverage_ws ON coverage(project_id, id);
CREATE TABLE IF NOT EXISTS llm_calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  thread_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  agent TEXT NOT NULL,
  profile TEXT NOT NULL,
  model TEXT NOT NULL,
  request TEXT NOT NULL,
  response TEXT NOT NULL,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  cache_read_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  recovered_calls INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS calls_thread ON llm_calls(thread_id, id);
`

// migrations add columns to databases created by older versions. A
// "duplicate column" error means it already ran.
var migrations = []string{
	`ALTER TABLE questions ADD COLUMN answer TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE questions ADD COLUMN proof_claims TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE questions ADD COLUMN repro TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE claims ADD COLUMN evidence_verified INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE claims ADD COLUMN receipt_id INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE claims ADD COLUMN evidence_kind TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE claims ADD COLUMN qualifier TEXT NOT NULL DEFAULT '{}'`,
	`ALTER TABLE claims ADD COLUMN supersedes TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE claims ADD COLUMN supersede_reason TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE claims ADD COLUMN assumed TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE claims ADD COLUMN assumed_reason TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE assertions ADD COLUMN program TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE assertions ADD COLUMN submitted_at INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE assertions ADD COLUMN response TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE assertions ADD COLUMN duplicate_of INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE questions ADD COLUMN last_refusal TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE questions ADD COLUMN condition TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE questions ADD COLUMN proof_policy TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE questions ADD COLUMN proof_evidence TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE questions ADD COLUMN objective_id INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE coverage ADD COLUMN objective_id INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE plan_runs ADD COLUMN script_run TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE threads ADD COLUMN kind TEXT NOT NULL DEFAULT 'static'`,
	`ALTER TABLE threads ADD COLUMN plan_id INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE plan_runs ADD COLUMN origin TEXT NOT NULL DEFAULT 'courier'`,
	`ALTER TABLE questions ADD COLUMN refusal_trace TEXT NOT NULL DEFAULT ''`,
}

// ThreadKinds is how the operator works: a static thread is the
// planner/objectives/receipts machinery; a dynamic one is chat-first hunting
// with run_step; an execution thread is seeded from a finding and its
// approved plan, with plan_emit pivoting the living plan.
var ThreadKinds = []string{"static", "dynamic", "execution"}

// DB wraps the SQLite handle.
type DB struct {
	db   *sql.DB
	path string
}

// Open opens (and migrates) the database at path.
func Open(path string) (*DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: one writer; keeps busy errors out of the picture
	// Legacy names first: the schema below creates the new tables, and a
	// rename into a table that already exists would fail. Both renames are
	// no-ops on a fresh database.
	if err := renameLegacySchema(db); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if err := renameLegacyColumns(db); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if _, err := db.Exec(evidenceSchema); err != nil {
		return nil, fmt.Errorf("migrate evidence: %w", err)
	}
	if _, err := db.Exec(lifecycleSchema); err != nil {
		return nil, fmt.Errorf("migrate lifecycle: %w", err)
	}
	if _, err := db.Exec(inferenceSchema); err != nil {
		return nil, fmt.Errorf("migrate inference: %w", err)
	}
	for _, m := range migrations {
		if _, err := db.Exec(m); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return nil, fmt.Errorf("migrate %q: %w", m, err)
		}
	}
	return &DB{db: db, path: path}, nil
}

// renameLegacySchema moves the pre-2c table names to their new spelling. A
// fresh database has none of the old names and this is a no-op; a database
// that was already migrated has the new names and is left alone.
func renameLegacySchema(db *sql.DB) error {
	for _, r := range [][2]string{
		{"goals", "questions"},
		{"cases", "objectives"},
		{"facts", "claims"},
		{"findings", "assertions"},
		{"attack_plans", "procedures"},
	} {
		old, err := tableExists(db, r[0])
		if err != nil || !old {
			if err != nil {
				return err
			}
			continue
		}
		fresh, err := tableExists(db, r[1])
		if err != nil {
			return err
		}
		if fresh {
			continue
		}
		if _, err := db.Exec("ALTER TABLE " + r[0] + " RENAME TO " + r[1]); err != nil {
			return err
		}
	}
	return nil
}

// renameLegacyColumns does the same for columns, after the schema and the
// additive migrations have run, so a column added under its old name above is
// moved once.
func renameLegacyColumns(db *sql.DB) error {
	for _, r := range [][3]string{
		{"threads", "workspace_id", "project_id"},
		{"questions", "workspace_id", "project_id"},
		{"questions", "case_id", "objective_id"},
		{"questions", "proof_facts", "proof_claims"},
		{"questions", "proof_fact_id", "proof_claim_id"},
		{"claims", "workspace_id", "project_id"},
		{"objectives", "workspace_id", "project_id"},
		{"assertions", "workspace_id", "project_id"},
		{"assertions", "case_id", "objective_id"},
		{"assertions", "severity", "assessment"},
		{"procedures", "finding_id", "assertion_id"},
		{"assertions", "fact_ids", "claim_ids"},
		{"procedures", "workspace_id", "project_id"},
		{"procedures", "case_id", "objective_id"},
		{"plan_runs", "workspace_id", "project_id"},
		{"coverage", "workspace_id", "project_id"},
		{"coverage", "case_id", "objective_id"},
		{"llm_calls", "workspace_id", "project_id"},
	} {
		ok, err := columnExists(db, r[0], r[1])
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if _, err := db.Exec("ALTER TABLE " + r[0] + " RENAME COLUMN " + r[1] + " TO " + r[2]); err != nil {
			return err
		}
	}
	return nil
}

func tableExists(db *sql.DB, name string) (bool, error) {
	var n int
	err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
	return n > 0, err
}

func columnExists(db *sql.DB, table, column string) (bool, error) {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// Close closes the database.
func (d *DB) Close() error { return d.db.Close() }

func now() int64 { return time.Now().UnixMilli() }

// ---- threads ----

type Thread struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	Title     string `json:"title"`
	SessionID string `json:"session_id"`
	// Kind selects how the thread works: static (the default run loop),
	// dynamic (chat-first with run_step), execution (seeded from a finding
	// and its approved plan, with plan_emit).
	Kind string `json:"kind"`
	// PlanID binds an execution thread to the plan it works: run_step
	// mirrors every probe into that plan's run records and plan_emit
	// amends it.
	PlanID    int64 `json:"plan_id"`
	CreatedAt int64 `json:"created_at"`
	UpdatedAt int64 `json:"updated_at"`
}

const threadCols = `id,project_id,title,session_id,kind,plan_id,created_at,updated_at`

func scanThread(sc interface{ Scan(...any) error }) (Thread, error) {
	var t Thread
	err := sc.Scan(&t.ID, &t.ProjectID, &t.Title, &t.SessionID, &t.Kind, &t.PlanID, &t.CreatedAt, &t.UpdatedAt)
	return t, err
}

func (d *DB) CreateThread(t Thread) error {
	if t.Kind == "" {
		t.Kind = "static"
	}
	t.CreatedAt, t.UpdatedAt = now(), now()
	_, err := d.db.Exec(`INSERT INTO threads(id,project_id,title,session_id,kind,plan_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`,
		t.ID, t.ProjectID, t.Title, t.SessionID, t.Kind, t.PlanID, t.CreatedAt, t.UpdatedAt)
	return err
}

func (d *DB) Thread(id string) (Thread, error) {
	t, err := scanThread(d.db.QueryRow(`SELECT `+threadCols+` FROM threads WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return t, fmt.Errorf("thread %s not found", id)
	}
	return t, err
}

func (d *DB) Threads(projectID string) ([]Thread, error) {
	rows, err := d.db.Query(`SELECT `+threadCols+` FROM threads WHERE project_id=? ORDER BY updated_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Thread{}
	for rows.Next() {
		t, err := scanThread(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) TouchThread(id, title, sessionID string) error {
	_, err := d.db.Exec(`UPDATE threads SET updated_at=?, title=CASE WHEN ?<>'' THEN ? ELSE title END, session_id=CASE WHEN ?<>'' THEN ? ELSE session_id END WHERE id=?`,
		now(), title, title, sessionID, sessionID, id)
	return err
}

func (d *DB) DeleteThread(id string) error {
	for _, q := range []string{`DELETE FROM events WHERE thread_id=?`, `DELETE FROM llm_calls WHERE thread_id=?`, `DELETE FROM threads WHERE id=?`} {
		if _, err := d.db.Exec(q, id); err != nil {
			return err
		}
	}
	return nil
}

// ---- events ----

type Event struct {
	ID        int64           `json:"id"`
	ThreadID  string          `json:"thread_id"`
	RunID     string          `json:"run_id"`
	Agent     string          `json:"agent"`
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt int64           `json:"created_at"`
}

func (d *DB) AddEvent(e *Event) error {
	e.CreatedAt = now()
	res, err := d.db.Exec(`INSERT INTO events(thread_id,run_id,agent,kind,payload,created_at) VALUES(?,?,?,?,?,?)`,
		e.ThreadID, e.RunID, e.Agent, e.Kind, string(e.Payload), e.CreatedAt)
	if err != nil {
		return err
	}
	e.ID, _ = res.LastInsertId()
	return nil
}

func (d *DB) Events(threadID string) ([]Event, error) {
	rows, err := d.db.Query(`SELECT id,thread_id,run_id,agent,kind,payload,created_at FROM events WHERE thread_id=? ORDER BY id`, threadID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		var p string
		if err := rows.Scan(&e.ID, &e.ThreadID, &e.RunID, &e.Agent, &e.Kind, &p, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Payload = json.RawMessage(p)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- objectives ----

// Objective is one operator objective: created per run, it bundles the questions the
// lead opens and the coverage its workers record (ARTEX's task layer).
type Objective struct {
	ID        int64  `json:"id"`
	ProjectID string `json:"project_id"`
	ThreadID  string `json:"thread_id"`
	RunID     string `json:"run_id"`
	Title     string `json:"title"`
	CreatedAt int64  `json:"created_at"`
}

func (d *DB) AddObjective(c *Objective) error {
	c.CreatedAt = now()
	res, err := d.db.Exec(`INSERT INTO objectives(project_id,thread_id,run_id,title,created_at) VALUES(?,?,?,?,?)`,
		c.ProjectID, c.ThreadID, c.RunID, c.Title, c.CreatedAt)
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	return nil
}

// Objectives lists a project's objectives, newest last.
func (d *DB) Objectives(projectID string) ([]Objective, error) {
	rows, err := d.db.Query(`SELECT id,project_id,thread_id,run_id,title,created_at FROM objectives WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Objective{}
	for rows.Next() {
		var c Objective
		if err := rows.Scan(&c.ID, &c.ProjectID, &c.ThreadID, &c.RunID, &c.Title, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- knowledge base ----

// ClaimEvidence is one cited claim's verification state at proof time: which
// acquisition the evidence quote verified against. The proof keeps it so an
// auditor can reproduce the judgment after an artifact is removed.
type ClaimEvidence struct {
	ClaimID    int64  `json:"claim_id"`
	Kind       string `json:"kind"` // recorded | artifact
	ReceiptID  int64  `json:"receipt_id,omitempty"`
	ArtifactID int64  `json:"artifact_id,omitempty"`
}

// RefusalTrace records the inputs and issues of the latest recorded refusal
// for the operator. It stays out of agent-facing Question payloads.
type RefusalTrace struct {
	Stage      string         `json:"stage"`
	ClaimIDs   []int64        `json:"claim_ids"`
	Issues     []RefusalIssue `json:"issues"`
	RecordedAt int64          `json:"recorded_at"`
}

type RefusalIssue struct {
	Message    string `json:"message"`
	ClaimID    int64  `json:"claim_id,omitempty"`
	ConflictID int64  `json:"conflict_id,omitempty"`
}

type Question struct {
	ID          int64  `json:"id"`
	ProjectID   string `json:"project_id"`
	ThreadID    string `json:"thread_id"`
	ObjectiveID int64  `json:"objective_id"`
	Text        string `json:"text"`
	// Condition is the environment the question was opened under, captured
	// from the project: the proof holds under these conditions, not
	// universally.
	Condition    string      `json:"condition,omitempty"`
	Status       string      `json:"status"`                   // open | proven
	ProofClaimID *int64      `json:"proof_claim_id,omitempty"` // first proof claim (older rows: the only one)
	ProofClaims  []int64     `json:"proof_claims"`
	Answer       string      `json:"answer"`
	Repro        []ReproStep `json:"repro"`
	// ProofPolicy is the pack policy the successful proof was judged under,
	// snapshotted as JSON (store.ProofPolicy). A later pack change does not
	// rewrite history: the proof reports the flags it was actually held to.
	ProofPolicy string `json:"proof_policy,omitempty"`
	// ProofEvidence preserves, per cited claim, which acquisition verified the
	// quote. The stored evidence_kind on a claim can change; this record does
	// not.
	ProofEvidence []ClaimEvidence `json:"proof_evidence"`
	// LastRefusal is why the last proof attempt was refused. The vector
	// planner reads it; nothing has to remember to forward it.
	LastRefusal  string        `json:"last_refusal,omitempty"`
	RefusalTrace *RefusalTrace `json:"-"`
	CreatedAt    int64         `json:"created_at"`
}

// Qualifier records the conditions a claim was observed under: the artifact
// it is about and the environment it was observed in. Free-form strings for
// now; a pack that needs structured pairs can tighten them later.
type Qualifier struct {
	SourceRef   string `json:"source_ref,omitempty"`
	Environment string `json:"environment,omitempty"`
}

type Claim struct {
	ID         int64  `json:"id"`
	ProjectID  string `json:"project_id"`
	ThreadID   string `json:"thread_id"`
	Agent      string `json:"agent"`
	Claim      string `json:"claim"`
	Confidence string `json:"confidence"` // observed | inferred
	Source     string `json:"source"`
	Address    string `json:"address"`
	Evidence   string `json:"evidence"`
	// Qualifier names what the claim observed and where: the source
	// reference is the artifact dimension of independence; two claims with
	// the same source_ref are one source, however different their quotes.
	Qualifier Qualifier `json:"qualifier"`
	// EvidenceVerified is set in code when the evidence quote was found,
	// whitespace-normalized, inside this thread's recorded tool output or an
	// attached text artifact. An observed claim whose quote was not found is
	// still stored as testimony: retained and reviewable, never proof.
	EvidenceVerified bool `json:"evidence_verified"`
	// EvidenceKind names the acquisition the selection verified against:
	// "recorded" (a harness-recorded tool result), "artifact" (an attached
	// file's stored content or digest), or "" (testimony, no verified
	// selection). Proof re-evaluates this; the stored value is a label for
	// the UI and reports.
	EvidenceKind string `json:"evidence_kind,omitempty"`
	// ReceiptID is the event id of the recorded tool result the evidence
	// quote was found in; 0 means no receipt. Two claims quoting one result
	// share it, which is what makes their acquisition count once.
	ReceiptID int64 `json:"receipt_id"`
	// Supersedes is the explicit edge: this claim updates those, and must
	// say why (SupersedeReason). The old rows are never edited; superseded
	// claims stay readable and citable historically.
	Supersedes      []int64 `json:"supersedes"`
	SupersedeReason string  `json:"supersede_reason,omitempty"`
	DerivedFrom     []int64 `json:"derived_from"`
	// Assumed marks a claim the operator believes but cannot prove:
	// "assumed_true" | "assumed_false", "" when not assumed. An assumed claim
	// never proves, whatever else it carries; AssumedReason says why.
	Assumed       string `json:"assumed,omitempty"`
	AssumedReason string `json:"assumed_reason,omitempty"`
	CreatedAt     int64  `json:"created_at"`
}

// Artifact is one file or hash the operator attached to a claim: the receipt an
// operator-sourced claim needs before it can prove. The bytes live in the data
// directory under their SHA-256; Size 0 means a hash-only attachment.
type Artifact struct {
	ID        int64  `json:"id"`
	ProjectID string `json:"project_id"`
	ClaimID   int64  `json:"claim_id"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Name      string `json:"name"`
	MediaType string `json:"media_type"`
	Origin    string `json:"origin"` // upload | hash
	CreatedAt int64  `json:"created_at"`
}

// ReproStep is one ordered step of a reproduction proof. Verified is set in
// code when the Observed quote was found in recorded tool output.
type ReproStep struct {
	Action   string `json:"action"`
	Observed string `json:"observed"`
	Verified bool   `json:"verified"`
}

// ProofPolicy is the snapshot a successful proof carries: the pack it was
// judged under and the flags of every provenance the pack resolved for that
// lane. History stays reproducible when the pack later changes.
type ProofPolicy struct {
	Pack       string             `json:"pack"`
	Provenance []ProvenancePolicy `json:"provenance"`
}

type ProvenancePolicy struct {
	ID               string `json:"id"`
	ProofCapable     bool   `json:"proof_capable"`
	RequiresArtifact bool   `json:"requires_artifact"`
	RequiresAddress  bool   `json:"requires_address"`
	RequiresSource   bool   `json:"requires_source"`
	RequiresRecord   bool   `json:"requires_record,omitempty"`
	DirectAllowed    bool   `json:"direct_allowed"`
}

// Hypothesis is one claim the plan exists to settle: a REASONED claim
// from the finding, queued for validation with its current classification
// and the tier the plan promotes it to.
type Hypothesis struct {
	Claim       string  `json:"claim"`
	Class       string  `json:"class"`        // VERIFIED | DEMONSTRATED | REASONED | NOT_PERFORMED
	TargetClass string  `json:"target_class"` // what this plan would promote it to
	PoeLevel    int     `json:"poe_level"`    // ARTEX ladder: 1 response variation .. 4 code-exec-as-SYSTEM
	GroundedIn  []int64 `json:"grounded_in"`  // static claims this one is reasoned from
}

// ProcedureStep is one approved-script probe. The script text is the contract:
// the executor runs it byte-identical or not at all. A step may
// declare a capture - substitute a value extracted from a prior step's
// RECORDED output into its placeholder before running. The rule is
// approved text; the value comes from the receipt log; both the template
// and the as-run script are recorded.
type ProcedureStep struct {
	Description string `json:"description"`
	Script      string `json:"script"`   // exact text the operator approves and the courier runs
	Tool        string `json:"tool"`     // powershell | cmd | python | browser | manual
	Expected    string `json:"expected"` // what a normal result looks like; deviations surface
	Promotes    string `json:"promotes"` // which hypothesis this step advances
	// Capture, when set, is executed deterministically before the run:
	// extract the first capture group of Capture from the recorded output
	// of the step indexed FromStep (0 = the previous step) and replace every
	// occurrence of Placeholder in the script with it.
	Placeholder string `json:"placeholder,omitempty"`
	FromStep    int    `json:"from_step,omitempty"`
	Capture     string `json:"capture,omitempty"`
}

// PlanRun is one executed step: the approved script verbatim, its captured
// output, exit code and duration. The sequence of a plan's runs IS the
// replay appendix, and the outputs are the receipt corpus for dynamic
// claims recorded against the plan's synthetic thread.
type PlanRun struct {
	ID          int64  `json:"id"`
	ProjectID   string `json:"project_id"`
	PlanID      int64  `json:"plan_id"`
	StepIndex   int    `json:"step_index"`
	Description string `json:"description"`
	Script      string `json:"script"`
	ScriptRun   string `json:"script_run"` // as executed: after any declared capture substitution
	Output      string `json:"output"`
	ExitCode    int    `json:"exit_code"`
	DurationMS  int64  `json:"duration_ms"`
	// Origin says who ran it: "courier" (the verbatim executor, the plan's
	// step array is its contract) or "thread" (run_step from an execution
	// thread, mirrored here so the run records hold every probe). Only
	// courier runs bind the amendment machinery: a chat probe is a receipt,
	// not a plan step, and amending the plan must not require restating it.
	Origin    string `json:"origin"`
	CreatedAt int64  `json:"created_at"`
}

// AttackPlan is the contract between the static lane and the dynamic one:
// drafted by the vector planner from a finding, approved by the operator
// (draft -> approved), executed only by a courier that cannot edit it.
type Procedure struct {
	ID           int64           `json:"id"`
	ProjectID    string          `json:"project_id"`
	ObjectiveID  int64           `json:"objective_id"`
	AssertionID  int64           `json:"assertion_id"`
	Title        string          `json:"title"`
	Scope        string          `json:"scope"`
	Hypotheses   []Hypothesis    `json:"hypotheses"`
	Steps        []ProcedureStep `json:"steps"`
	NoGo         string          `json:"no_go"`
	Status       string          `json:"status"` // draft | approved | refused | executing | completed
	RefuseReason string          `json:"refuse_reason"`
	CreatedAt    int64           `json:"created_at"`
	UpdatedAt    int64           `json:"updated_at"`
}

// ProcedureStatuses is the approval lifecycle. draft -> approved|refused is
// OPERATOR-ONLY; executing/completed/aborted are set by the engine when a
// run starts and ends. An agent never approves a plan.
var ProcedureStatuses = []string{"draft", "approved", "refused", "executing", "completed", "aborted"}

// Finding is the disclosure object: the claim a submission is built from,
// bound to the verified claims and machine-checked repro steps that prove
// it (ARTEX's finding, with a bounty lifecycle).
type Assertion struct {
	ID          int64       `json:"id"`
	ProjectID   string      `json:"project_id"`
	ObjectiveID int64       `json:"objective_id"`
	Title       string      `json:"title"`
	Assessment  string      `json:"assessment"`
	Status      string      `json:"status"`
	Program     string      `json:"program,omitempty"`
	SubmittedAt int64       `json:"submitted_at,omitempty"`
	Response    string      `json:"response,omitempty"`
	DuplicateOf int64       `json:"duplicate_of,omitempty"`
	Summary     string      `json:"summary"`
	ClaimIDs    []int64     `json:"claim_ids"`
	Repro       []ReproStep `json:"repro"`
	CreatedAt   int64       `json:"created_at"`
	UpdatedAt   int64       `json:"updated_at"`
}

func (d *DB) AddQuestion(g *Question) error {
	g.CreatedAt, g.Status, g.ProofClaims = now(), "open", []int64{}
	res, err := d.db.Exec(`INSERT INTO questions(project_id,thread_id,objective_id,text,condition,status,created_at) VALUES(?,?,?,?,?,?,?)`,
		g.ProjectID, g.ThreadID, g.ObjectiveID, g.Text, g.Condition, g.Status, g.CreatedAt)
	if err != nil {
		return err
	}
	g.ID, _ = res.LastInsertId()
	return nil
}

const questionCols = `id,project_id,thread_id,objective_id,text,condition,status,proof_claim_id,proof_claims,answer,repro,proof_policy,proof_evidence,last_refusal,refusal_trace,created_at`

func scanQuestion(sc interface{ Scan(...any) error }) (Question, error) {
	var g Question
	var proof sql.NullInt64
	var pf, repro, pe, refusal string
	err := sc.Scan(&g.ID, &g.ProjectID, &g.ThreadID, &g.ObjectiveID, &g.Text, &g.Condition, &g.Status, &proof, &pf, &g.Answer, &repro, &g.ProofPolicy, &pe, &g.LastRefusal, &refusal, &g.CreatedAt)
	if err != nil {
		return g, err
	}
	_ = json.Unmarshal([]byte(pf), &g.ProofClaims)
	if repro != "" {
		_ = json.Unmarshal([]byte(repro), &g.Repro)
	}
	if pe != "" {
		_ = json.Unmarshal([]byte(pe), &g.ProofEvidence)
	}
	if refusal != "" {
		_ = json.Unmarshal([]byte(refusal), &g.RefusalTrace)
	}
	if g.ProofEvidence == nil {
		g.ProofEvidence = []ClaimEvidence{}
	}
	if proof.Valid {
		g.ProofClaimID = &proof.Int64
		if len(g.ProofClaims) == 0 {
			g.ProofClaims = []int64{proof.Int64}
		}
	}
	if g.ProofClaims == nil {
		g.ProofClaims = []int64{}
	}
	if g.Repro == nil {
		g.Repro = []ReproStep{}
	}
	return g, nil
}

func (d *DB) Question(projectID string, id int64) (Question, error) {
	g, err := scanQuestion(d.db.QueryRow(`SELECT `+questionCols+` FROM questions WHERE project_id=? AND id=?`, projectID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return g, fmt.Errorf("question %d not found in this project", id)
	}
	return g, err
}

// ProveQuestion closes a question with the claims that establish it, the answer,
// (for a reproduction) the ordered, already-verified steps, and the pack policy
// the proof was judged under.
func (d *DB) ProveQuestion(projectID string, questionID int64, claimIDs []int64, answer string, repro []ReproStep, policy string, evidence []ClaimEvidence) error {
	if len(claimIDs) == 0 {
		return fmt.Errorf("no proof claims")
	}
	pf, _ := json.Marshal(claimIDs)
	rj := ""
	if len(repro) > 0 {
		b, _ := json.Marshal(repro)
		rj = string(b)
	}
	ej, _ := json.Marshal(evidence)
	_, err := d.db.Exec(`UPDATE questions SET status='proven', proof_claim_id=?, proof_claims=?, answer=?, repro=?, proof_policy=?, proof_evidence=? WHERE project_id=? AND id=?`,
		claimIDs[0], string(pf), answer, rj, policy, string(ej), projectID, questionID)
	return err
}

func (d *DB) Questions(projectID string) ([]Question, error) {
	rows, err := d.db.Query(`SELECT `+questionCols+` FROM questions WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Question{}
	for rows.Next() {
		g, err := scanQuestion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (d *DB) AddClaim(f *Claim) error {
	f.CreatedAt = now()
	if f.DerivedFrom == nil {
		f.DerivedFrom = []int64{}
	}
	if f.Supersedes == nil {
		f.Supersedes = []int64{}
	}
	df, _ := json.Marshal(f.DerivedFrom)
	sp, _ := json.Marshal(f.Supersedes)
	qj, _ := json.Marshal(f.Qualifier)
	res, err := d.db.Exec(`INSERT INTO claims(project_id,thread_id,agent,claim,confidence,source,address,evidence,qualifier,evidence_verified,evidence_kind,receipt_id,supersedes,supersede_reason,derived_from,assumed,assumed_reason,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.ProjectID, f.ThreadID, f.Agent, f.Claim, f.Confidence, f.Source, f.Address, f.Evidence, string(qj), f.EvidenceVerified, f.EvidenceKind, f.ReceiptID, string(sp), f.SupersedeReason, string(df), f.Assumed, f.AssumedReason, f.CreatedAt)
	if err != nil {
		return err
	}
	f.ID, _ = res.LastInsertId()
	return nil
}

func (d *DB) Claim(projectID string, id int64) (Claim, error) {
	fs, err := d.claims(`WHERE project_id=? AND id=?`, projectID, id)
	if err != nil {
		return Claim{}, err
	}
	if len(fs) == 0 {
		return Claim{}, fmt.Errorf("claim %d not found in this project", id)
	}
	return fs[0], nil
}

// SetClaimVerified records the machine-checked state of a claim's evidence:
// which acquisition verified it (0 receipt when only an artifact did), and the
// acquisition kind. The re-verify pass and evaluation-time checks both use it.
func (d *DB) SetClaimVerified(projectID string, claimID int64, verified bool, receiptID int64, kind string) error {
	v := 0
	if verified {
		v = 1
	}
	_, err := d.db.Exec(`UPDATE claims SET evidence_verified=?, evidence_kind=?, receipt_id=? WHERE project_id=? AND id=?`, v, kind, receiptID, projectID, claimID)
	return err
}

// Claims lists claims, optionally filtered by an address substring.
func (d *DB) Claims(projectID, address string) ([]Claim, error) {
	if address = strings.TrimSpace(address); address != "" {
		return d.claims(`WHERE project_id=? AND lower(address) LIKE ? ORDER BY id`, projectID, "%"+strings.ToLower(address)+"%")
	}
	return d.claims(`WHERE project_id=? ORDER BY id`, projectID)
}

func (d *DB) claims(where string, args ...any) ([]Claim, error) {
	rows, err := d.db.Query(`SELECT id,project_id,thread_id,agent,claim,confidence,source,address,evidence,qualifier,evidence_verified,evidence_kind,receipt_id,supersedes,supersede_reason,derived_from,assumed,assumed_reason,created_at FROM claims `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Claim{}
	for rows.Next() {
		var f Claim
		var df, qj, sp string
		var ev int
		if err := rows.Scan(&f.ID, &f.ProjectID, &f.ThreadID, &f.Agent, &f.Claim, &f.Confidence, &f.Source, &f.Address, &f.Evidence, &qj, &ev, &f.EvidenceKind, &f.ReceiptID, &sp, &f.SupersedeReason, &df, &f.Assumed, &f.AssumedReason, &f.CreatedAt); err != nil {
			return nil, err
		}
		f.EvidenceVerified = ev != 0
		_ = json.Unmarshal([]byte(df), &f.DerivedFrom)
		_ = json.Unmarshal([]byte(qj), &f.Qualifier)
		_ = json.Unmarshal([]byte(sp), &f.Supersedes)
		out = append(out, f)
	}
	return out, rows.Err()
}

// ---- conflicts ----

// ConflictResolutions is the vocabulary a resolution can carry. The first two
// close the conflict (the claims are reconciled: both true under their
// conditions, or one supersedes the other). remains_open records the
// operator's judgement that the disagreement is real, so the conflict keeps
// blocking both parties.
var ConflictResolutions = []string{"conditions_differ", "superseded", "remains_open"}

type Conflict struct {
	ID         int64  `json:"id"`
	ProjectID  string `json:"project_id"`
	Subject    string `json:"subject"`
	ClaimA     int64  `json:"claim_a"`
	ClaimB     int64  `json:"claim_b"`
	Status     string `json:"status"`     // open | resolved
	Resolution string `json:"resolution"` // conditions_differ | superseded | remains_open
	Reason     string `json:"reason"`
	ResolvedBy string `json:"resolved_by"`
	CreatedAt  int64  `json:"created_at"`
	ResolvedAt int64  `json:"resolved_at"`
}

func (d *DB) AddConflict(c *Conflict) error {
	c.Status, c.CreatedAt = "open", now()
	res, err := d.db.Exec(`INSERT INTO conflicts(project_id,subject,claim_a,claim_b,status,reason,created_at) VALUES(?,?,?,?,?,?,?)`,
		c.ProjectID, c.Subject, c.ClaimA, c.ClaimB, c.Status, c.Reason, c.CreatedAt)
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	return nil
}

// ResolveConflict records the operator's verdict. conditions_differ and
// superseded close the conflict; remains_open keeps it open (the disagreement
// is real) while recording why, so the same verdict is not re-derived.
func (d *DB) ResolveConflict(projectID string, id int64, resolution, reason, by string) error {
	status, resolvedAt := "resolved", now()
	if resolution == "remains_open" {
		status, resolvedAt = "open", 0
	}
	res, err := d.db.Exec(`UPDATE conflicts SET status=?, resolution=?, reason=?, resolved_by=?, resolved_at=? WHERE project_id=? AND id=? AND status='open'`,
		status, resolution, reason, by, resolvedAt, projectID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("conflict %d is not open in this project", id)
	}
	return nil
}

func (d *DB) Conflict(projectID string, id int64) (Conflict, error) {
	cs, err := d.conflicts(`WHERE project_id=? AND id=?`, projectID, id)
	if err != nil {
		return Conflict{}, err
	}
	if len(cs) == 0 {
		return Conflict{}, fmt.Errorf("conflict %d not found in this project", id)
	}
	return cs[0], nil
}

func (d *DB) Conflicts(projectID string) ([]Conflict, error) {
	return d.conflicts(`WHERE project_id=? ORDER BY id`, projectID)
}

// OpenConflicts lists the conflicts that still block their claims.
func (d *DB) OpenConflicts(projectID string) ([]Conflict, error) {
	return d.conflicts(`WHERE project_id=? AND status='open' ORDER BY id`, projectID)
}

func (d *DB) conflicts(where string, args ...any) ([]Conflict, error) {
	rows, err := d.db.Query(`SELECT id,project_id,subject,claim_a,claim_b,status,resolution,reason,resolved_by,created_at,resolved_at FROM conflicts `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Conflict{}
	for rows.Next() {
		var c Conflict
		if err := rows.Scan(&c.ID, &c.ProjectID, &c.Subject, &c.ClaimA, &c.ClaimB, &c.Status, &c.Resolution, &c.Reason, &c.ResolvedBy, &c.CreatedAt, &c.ResolvedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CurrentClaims is the current set for one condition: the newest eligible
// claim per subject, minus every claim another explicitly supersedes. It is a
// view, not a mutation — old claims stay in the record and remain citable
// historically. A claim's subject is its locator; a claim with no locator is
// its own subject. An empty condition does not filter. Assumed claims are
// never eligible: an assumption is context, not a conclusion.
func (d *DB) CurrentClaims(projectID, condition string) ([]Claim, error) {
	claims, err := d.Claims(projectID, "")
	if err != nil {
		return nil, err
	}
	superseded := map[int64]bool{}
	for _, f := range claims {
		for _, id := range f.Supersedes {
			superseded[id] = true
		}
	}
	best := map[string]Claim{}
	for _, f := range claims {
		if f.Assumed != "" || superseded[f.ID] {
			continue
		}
		if condition != "" && f.Qualifier.Environment != condition {
			continue
		}
		key := claimSubject(f)
		if cur, ok := best[key]; !ok || f.ID > cur.ID {
			best[key] = f
		}
	}
	out := make([]Claim, 0, len(best))
	for _, f := range best {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func claimSubject(f Claim) string {
	if a := strings.ToLower(strings.TrimSpace(f.Address)); a != "" {
		return "at:" + a
	}
	return "claim:" + strings.ToLower(strings.Join(strings.Fields(f.Claim), " "))
}

// ---- intents ----

// Intent is one worker-sized assignment, stored rather than inferred from a
// worker_start payload: it outlives the run that made it, and the planner can
// ask what has already been tried. Origin: planner | lead | operator.
type Intent struct {
	ID          int64  `json:"id"`
	ProjectID   string `json:"project_id"`
	ObjectiveID int64  `json:"objective_id"`
	ThreadID    string `json:"thread_id"`
	RunID       string `json:"run_id"`
	QuestionID  int64  `json:"question_id"`
	Agent       string `json:"agent"`
	Text        string `json:"text"`
	Origin      string `json:"origin"`
	Status      string `json:"status"`
	CreatedAt   int64  `json:"created_at"`
}

func (d *DB) AddIntent(i *Intent) error {
	i.CreatedAt, i.Status = now(), "open"
	res, err := d.db.Exec(`INSERT INTO intents(project_id,objective_id,thread_id,run_id,question_id,agent,text,origin,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		i.ProjectID, i.ObjectiveID, i.ThreadID, i.RunID, i.QuestionID, i.Agent, i.Text, i.Origin, i.Status, i.CreatedAt)
	if err != nil {
		return err
	}
	i.ID, _ = res.LastInsertId()
	return nil
}

func (d *DB) SetIntentStatus(id int64, status string) error {
	_, err := d.db.Exec(`UPDATE intents SET status=? WHERE id=?`, status, id)
	return err
}

// Intents lists what has been asked in a project, optionally for one objective.
func (d *DB) Intents(projectID string, objectiveID int64) ([]Intent, error) {
	rows, err := d.db.Query(`SELECT id,project_id,objective_id,thread_id,run_id,question_id,agent,text,origin,status,created_at FROM intents WHERE project_id=? AND (?=0 OR objective_id=?) ORDER BY id`, projectID, objectiveID, objectiveID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Intent{}
	for rows.Next() {
		var i Intent
		if err := rows.Scan(&i.ID, &i.ProjectID, &i.ObjectiveID, &i.ThreadID, &i.RunID, &i.QuestionID, &i.Agent, &i.Text, &i.Origin, &i.Status, &i.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// ---- artifacts ----

func (d *DB) AddArtifact(a *Artifact) error {
	a.CreatedAt = now()
	res, err := d.db.Exec(`INSERT INTO claim_artifacts(project_id,claim_id,sha256,size,name,media_type,origin,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		a.ProjectID, a.ClaimID, a.SHA256, a.Size, a.Name, a.MediaType, a.Origin, a.CreatedAt)
	if err != nil {
		return err
	}
	a.ID, _ = res.LastInsertId()
	return nil
}

// ClaimArtifacts lists what the operator attached to one claim.
func (d *DB) ClaimArtifacts(projectID string, claimID int64) ([]Artifact, error) {
	rows, err := d.db.Query(`SELECT id,project_id,claim_id,sha256,size,name,media_type,origin,created_at FROM claim_artifacts WHERE project_id=? AND claim_id=? ORDER BY id`, projectID, claimID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Artifact{}
	for rows.Next() {
		var a Artifact
		if err := rows.Scan(&a.ID, &a.ProjectID, &a.ClaimID, &a.SHA256, &a.Size, &a.Name, &a.MediaType, &a.Origin, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ArtifactBytes reads the stored content of an uploaded artifact: the
// acquisition an evidence selection is checked against. Hash-only attachments
// (Size 0) have no stored content, and an empty hash is refused.
func (d *DB) ArtifactBytes(sha string) ([]byte, error) {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if len(sha) != 64 {
		return nil, fmt.Errorf("artifact digest %q is not a sha256", sha)
	}
	for _, c := range sha {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return nil, fmt.Errorf("artifact digest %q is not hexadecimal", sha)
		}
	}
	return os.ReadFile(filepath.Join(filepath.Dir(d.path), "artifacts", sha))
}

// Artifact finds one attachment by id.
func (d *DB) Artifact(projectID string, id int64) (Artifact, error) {
	var a Artifact
	err := d.db.QueryRow(`SELECT id,project_id,claim_id,sha256,size,name,media_type,origin,created_at FROM claim_artifacts WHERE project_id=? AND id=?`, projectID, id).
		Scan(&a.ID, &a.ProjectID, &a.ClaimID, &a.SHA256, &a.Size, &a.Name, &a.MediaType, &a.Origin, &a.CreatedAt)
	if err != nil {
		return Artifact{}, fmt.Errorf("artifact %d not found in this project", id)
	}
	return a, nil
}

// DeleteArtifact removes one attachment and returns the row, so the caller can
// drop the blob when nothing else references its hash.
func (d *DB) DeleteArtifact(projectID string, id int64) (Artifact, error) {
	a, err := d.Artifact(projectID, id)
	if err != nil {
		return Artifact{}, err
	}
	if _, err := d.db.Exec(`DELETE FROM claim_artifacts WHERE project_id=? AND id=?`, projectID, id); err != nil {
		return Artifact{}, err
	}
	return a, nil
}

// ArtifactRefs counts attachment rows pointing at a hash.
func (d *DB) ArtifactRefs(sha string) (int, error) {
	var n int
	err := d.db.QueryRow(`SELECT count(*) FROM claim_artifacts WHERE sha256=?`, sha).Scan(&n)
	return n, err
}

// ProjectArtifacts lists every attachment in a project, oldest first.
func (d *DB) ProjectArtifacts(projectID string) ([]Artifact, error) {
	rows, err := d.db.Query(`SELECT id,project_id,claim_id,sha256,size,name,media_type,origin,created_at FROM claim_artifacts WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Artifact{}
	for rows.Next() {
		var a Artifact
		if err := rows.Scan(&a.ID, &a.ProjectID, &a.ClaimID, &a.SHA256, &a.Size, &a.Name, &a.MediaType, &a.Origin, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---- coverage ----

// Coverage is one examined surface: what was looked at and how it turned out.
// Outcomes: examined, no_issue_found, ruled_out, not_applicable, needs_follow_up.
type Coverage struct {
	ID          int64  `json:"id"`
	ProjectID   string `json:"project_id"`
	ThreadID    string `json:"thread_id"`
	ObjectiveID int64  `json:"objective_id"`
	Agent       string `json:"agent"`
	Surface     string `json:"surface"` // a function address or name, a range, a region
	Outcome     string `json:"outcome"`
	Note        string `json:"note"`
	CreatedAt   int64  `json:"created_at"`
}

func (d *DB) AddCoverage(c *Coverage) error {
	c.CreatedAt = now()
	res, err := d.db.Exec(`INSERT INTO coverage(project_id,thread_id,objective_id,agent,surface,outcome,note,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		c.ProjectID, c.ThreadID, c.ObjectiveID, c.Agent, c.Surface, c.Outcome, c.Note, c.CreatedAt)
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	return nil
}

// CoverageList returns the ledger for a project, oldest first.
func (d *DB) CoverageList(projectID string) ([]Coverage, error) {
	rows, err := d.db.Query(`SELECT id,project_id,thread_id,objective_id,agent,surface,outcome,note,created_at FROM coverage WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Coverage{}
	for rows.Next() {
		var c Coverage
		if err := rows.Scan(&c.ID, &c.ProjectID, &c.ThreadID, &c.ObjectiveID, &c.Agent, &c.Surface, &c.Outcome, &c.Note, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ToolResult is one recorded tool output: the event that printed it and the
// text. The event id is the receipt's identity — two evidence quotes found in
// the same output share one acquisition, whatever their wording.
type ToolResult struct {
	EventID int64
	Text    string
}

// ToolResultTexts returns the stored text of every tool result recorded for
// a thread, in order, with the event id each came from: the corpus the
// evidence-verification quotes are checked against. Each text is capped at
// the engine's event truncation limit; quotes taken from the tail of a very
// long tool output may not be found.
//
// Only acquisitions count. Two kinds of result are left out, because a quote
// found in them would be the harness or the model attesting to itself:
//
//   - error results: a refusal or failure message often echoes the caller's
//     own arguments, so any text could be planted in one by sending it;
//   - results of the harness's own tools (NotAcquisition): kb_list re-prints
//     stored claims and their evidence, so a testimony quote recorded once
//     would verify on the next claim; dispatch_worker returns a worker's
//     prose; plan_emit returns the model's plan.
//
// A result is matched to its tool by the call id of the latest tool_use from
// the same agent, since call ids repeat across agents and runs.
func (d *DB) ToolResultTexts(threadID string) ([]ToolResult, error) {
	rows, err := d.db.Query(`SELECT id, agent, kind, payload FROM events WHERE thread_id=? AND kind IN ('tool_use','tool_result') ORDER BY id`, threadID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ToolResult{}
	names := map[string]string{} // agent|call id → tool name
	for rows.Next() {
		var id int64
		var agent, kind, p string
		if err := rows.Scan(&id, &agent, &kind, &p); err != nil {
			return nil, err
		}
		var pl struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Text    string `json:"text"`
			IsError bool   `json:"is_error"`
		}
		if json.Unmarshal([]byte(p), &pl) != nil {
			continue
		}
		if kind == "tool_use" {
			names[agent+"|"+pl.ID] = pl.Name
			continue
		}
		if pl.Text == "" || pl.IsError || NotAcquisition(names[agent+"|"+pl.ID]) {
			continue
		}
		out = append(out, ToolResult{EventID: id, Text: pl.Text})
	}
	return out, rows.Err()
}

// NotAcquisition reports whether a tool's output is the harness's own
// projection or a model's text rather than something observed in the world.
// Such output can never be a receipt.
func NotAcquisition(toolName string) bool {
	return strings.HasPrefix(toolName, "kb_") || toolName == "dispatch_worker" || toolName == "plan_emit"
}

// ---- findings ----

func (d *DB) AddAssertion(f *Assertion) error {
	f.CreatedAt, f.UpdatedAt = now(), now()
	if f.ClaimIDs == nil {
		f.ClaimIDs = []int64{}
	}
	if f.Repro == nil {
		f.Repro = []ReproStep{}
	}
	fi, _ := json.Marshal(f.ClaimIDs)
	rj := ""
	if len(f.Repro) > 0 {
		b, _ := json.Marshal(f.Repro)
		rj = string(b)
	}
	res, err := d.db.Exec(`INSERT INTO assertions(project_id,objective_id,title,assessment,status,summary,claim_ids,repro,program,submitted_at,response,duplicate_of,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.ProjectID, f.ObjectiveID, f.Title, f.Assessment, f.Status, f.Summary, string(fi), rj, f.Program, f.SubmittedAt, f.Response, f.DuplicateOf, f.CreatedAt, f.UpdatedAt)
	if err != nil {
		return err
	}
	f.ID, _ = res.LastInsertId()
	return nil
}

func (d *DB) Assertion(projectID string, id int64) (Assertion, error) {
	var f Assertion
	var fi, repro string
	err := d.db.QueryRow(`SELECT id,project_id,objective_id,title,assessment,status,summary,claim_ids,repro,program,submitted_at,response,duplicate_of,created_at,updated_at FROM assertions WHERE project_id=? AND id=?`, projectID, id).
		Scan(&f.ID, &f.ProjectID, &f.ObjectiveID, &f.Title, &f.Assessment, &f.Status, &f.Summary, &fi, &repro, &f.Program, &f.SubmittedAt, &f.Response, &f.DuplicateOf, &f.CreatedAt, &f.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return f, fmt.Errorf("assertion %d not found in this project", id)
	}
	if err != nil {
		return f, err
	}
	_ = json.Unmarshal([]byte(fi), &f.ClaimIDs)
	if repro != "" {
		_ = json.Unmarshal([]byte(repro), &f.Repro)
	}
	if f.ClaimIDs == nil {
		f.ClaimIDs = []int64{}
	}
	if f.Repro == nil {
		f.Repro = []ReproStep{}
	}
	return f, nil
}

func (d *DB) Assertions(projectID string) ([]Assertion, error) {
	rows, err := d.db.Query(`SELECT id,project_id,objective_id,title,assessment,status,summary,claim_ids,repro,program,submitted_at,response,duplicate_of,created_at,updated_at FROM assertions WHERE project_id=? ORDER BY id DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Assertion{}
	for rows.Next() {
		var f Assertion
		var fi, repro string
		if err := rows.Scan(&f.ID, &f.ProjectID, &f.ObjectiveID, &f.Title, &f.Assessment, &f.Status, &f.Summary, &fi, &repro, &f.Program, &f.SubmittedAt, &f.Response, &f.DuplicateOf, &f.CreatedAt, &f.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(fi), &f.ClaimIDs)
		if repro != "" {
			_ = json.Unmarshal([]byte(repro), &f.Repro)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// SetAssertionSubmission records the external step: which program, when, and
// what came back. DuplicateOf points at the assertion this one repeats.
func (d *DB) SetAssertionSubmission(projectID string, id int64, program, response string, duplicateOf int64) error {
	submitted := int64(0)
	if strings.TrimSpace(program) != "" {
		submitted = now()
	}
	_, err := d.db.Exec(`UPDATE assertions SET program=?, submitted_at=?, response=?, duplicate_of=?, updated_at=? WHERE project_id=? AND id=?`,
		program, submitted, response, duplicateOf, now(), projectID, id)
	return err
}

// SetQuestionRefusal records why a proof was refused, so the vector planner
// can read it instead of being told about it.
func (d *DB) SetQuestionRefusal(projectID string, id int64, reason string, trace RefusalTrace) error {
	trace.RecordedAt = now()
	encoded, err := json.Marshal(trace)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(`UPDATE questions SET last_refusal=?, refusal_trace=? WHERE project_id=? AND id=?`, reason, string(encoded), projectID, id)
	return err
}

// OpenRefusals lists questions of one objective whose last proof was refused.
func (d *DB) OpenRefusals(projectID string, objectiveID int64) ([]Question, error) {
	rows, err := d.db.Query(`SELECT `+questionCols+` FROM questions WHERE project_id=? AND last_refusal<>' AND (?=0 OR objective_id=?) ORDER BY id`, projectID, objectiveID, objectiveID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Question{}
	for rows.Next() {
		q, err := scanQuestion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// SetAssertionStatus moves an assertion along the disclosure lifecycle. The
// operator owns this transition and the pack owns the allowed values: an agent
// never marks its own assertion accepted.
func (d *DB) SetAssertionStatus(projectID string, id int64, status string, allowed []string) error {
	ok := false
	for _, st := range allowed {
		if st == status {
			ok = true
			break
		}
	}
	if !ok {
		return fmt.Errorf("status must be one of %s", strings.Join(allowed, ", "))
	}
	_, err := d.db.Exec(`UPDATE assertions SET status=?, updated_at=? WHERE project_id=? AND id=?`, status, now(), projectID, id)
	return err
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// ---- attack plans ----

func planScan(sc interface{ Scan(...any) error }) (Procedure, error) {
	var p Procedure
	var hyp, steps string
	err := sc.Scan(&p.ID, &p.ProjectID, &p.ObjectiveID, &p.AssertionID, &p.Title, &p.Scope, &hyp, &steps, &p.NoGo, &p.Status, &p.RefuseReason, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return p, err
	}
	_ = json.Unmarshal([]byte(hyp), &p.Hypotheses)
	_ = json.Unmarshal([]byte(steps), &p.Steps)
	if p.Hypotheses == nil {
		p.Hypotheses = []Hypothesis{}
	}
	if p.Steps == nil {
		p.Steps = []ProcedureStep{}
	}
	return p, nil
}

const planCols = `id,project_id,objective_id,assertion_id,title,scope,hypotheses,steps,no_go,status,refuse_reason,created_at,updated_at`

func (d *DB) AddProcedure(p *Procedure) error {
	p.CreatedAt, p.UpdatedAt = now(), now()
	if p.Status == "" {
		p.Status = "draft"
	}
	hb, _ := json.Marshal(p.Hypotheses)
	sb, _ := json.Marshal(p.Steps)
	res, err := d.db.Exec(`INSERT INTO procedures(project_id,objective_id,assertion_id,title,scope,hypotheses,steps,no_go,status,refuse_reason,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ProjectID, p.ObjectiveID, p.AssertionID, p.Title, p.Scope, string(hb), string(sb), p.NoGo, p.Status, p.RefuseReason, p.CreatedAt, p.UpdatedAt)
	if err != nil {
		return err
	}
	p.ID, _ = res.LastInsertId()
	return nil
}

func (d *DB) Procedure(projectID string, id int64) (Procedure, error) {
	p, err := planScan(d.db.QueryRow(`SELECT `+planCols+` FROM procedures WHERE project_id=? AND id=?`, projectID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Procedure{}, fmt.Errorf("plan %d not found in this project", id)
	}
	return p, err
}

func (d *DB) Procedures(projectID string) ([]Procedure, error) {
	rows, err := d.db.Query(`SELECT `+planCols+` FROM procedures WHERE project_id=? ORDER BY id DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Procedure{}
	for rows.Next() {
		p, err := planScan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetPlanStatus advances the plan lifecycle. draft -> approved/refused is
// the operator's signature; executing/completed are the engine's.
func (d *DB) SetProcedureStatus(projectID string, id int64, status, refuseReason string) error {
	var allowed []string
	cur, err := d.Procedure(projectID, id)
	if err != nil {
		return err
	}
	switch cur.Status {
	case "draft":
		allowed = []string{"approved", "refused"}
	case "approved":
		allowed = []string{"executing", "refused"}
	case "executing":
		allowed = []string{"completed", "aborted"}
	default:
		return fmt.Errorf("plan is %s; no further transitions", cur.Status)
	}
	if !contains(allowed, status) {
		return fmt.Errorf("cannot move a %s plan to %s (allowed: %s)", cur.Status, status, strings.Join(allowed, ", "))
	}
	_, err = d.db.Exec(`UPDATE procedures SET status=?, refuse_reason=?, updated_at=? WHERE project_id=? AND id=?`,
		status, refuseReason, now(), projectID, id)
	return err
}

func (d *DB) AddPlanRun(r *PlanRun) error {
	r.CreatedAt = now()
	if r.Origin == "" {
		r.Origin = "courier"
	}
	res, err := d.db.Exec(`INSERT INTO plan_runs(project_id,plan_id,step_index,description,script,script_run,output,exit_code,duration_ms,origin,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		r.ProjectID, r.PlanID, r.StepIndex, r.Description, r.Script, r.ScriptRun, r.Output, r.ExitCode, r.DurationMS, r.Origin, r.CreatedAt)
	if err != nil {
		return err
	}
	r.ID, _ = res.LastInsertId()
	return err
}

// PlanRuns lists a plan's executed steps in order — the replay record.
func (d *DB) PlanRuns(planID int64) ([]PlanRun, error) {
	rows, err := d.db.Query(`SELECT id,project_id,plan_id,step_index,description,script,script_run,output,exit_code,duration_ms,origin,created_at FROM plan_runs WHERE plan_id=? ORDER BY id`, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PlanRun{}
	for rows.Next() {
		var r PlanRun
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.PlanID, &r.StepIndex, &r.Description, &r.Script, &r.ScriptRun, &r.Output, &r.ExitCode, &r.DurationMS, &r.Origin, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PlanRevision is one amendment's snapshot: the step array as it stood
// BEFORE the change, with the reason the work pivoted. The chain of
// revisions is the plan's honest history - executed steps stay in the
// record, dead ends are explained in the report, not deleted.
type PlanRevision struct {
	ID        int64           `json:"id"`
	PlanID    int64           `json:"plan_id"`
	Steps     []ProcedureStep `json:"steps"`
	Reason    string          `json:"reason"`
	CreatedAt int64           `json:"created_at"`
}

// truncateRunes caps a string at n runes with an ellipsis.
func truncateRunes(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

// AmendPlan applies an amendment to a plan's PENDING tail: executed steps
// are immutable history, so every step that has a recorded run must appear
// in the new step array, unchanged and in order (an in-order subsequence
// match on script and description). Rewrites, inserts and deletes of
// not-yet-executed steps are free. The prior step array is snapshotted into
// the revision chain with the amendment's reason.
func (d *DB) AmendProcedure(projectID string, planID int64, steps []ProcedureStep, reason string) error {
	p, err := d.Procedure(projectID, planID)
	if err != nil {
		return err
	}
	runs, err := d.PlanRuns(planID)
	if err != nil {
		return err
	}
	// The executed courier sequence, deduplicated (a resumed step re-runs the
	// same script; the plan carries it once, the run log carries every
	// attempt). Thread-run probes (origin "thread") are receipts, not plan
	// steps: they land in the run records through run_step but never bind
	// this check — amending the plan must not require restating a chat probe.
	type executedStep struct{ script, description string }
	var seq []executedStep
	seen := map[executedStep]bool{}
	for _, r := range runs {
		if r.Origin == "thread" {
			continue
		}
		k := executedStep{r.Script, r.Description}
		if !seen[k] {
			seen[k] = true
			seq = append(seq, k)
		}
	}
	idx := 0
	for _, k := range seq {
		found := false
		for j := idx; j < len(steps); j++ {
			if steps[j].Script == k.script && steps[j].Description == k.description {
				idx = j + 1
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("amendment refused: the executed step %q is history and cannot be changed, reordered-before, or removed. Rewrite the pending tail instead; if the step turned out not to matter, say so in the amendment reason and it will appear in the report", truncateRunes(k.description, 60))
		}
	}
	// Snapshot the prior steps as the revision, then apply.
	prior, _ := json.Marshal(p.Steps)
	if _, err := d.db.Exec(`INSERT INTO plan_revisions(plan_id,steps,reason,created_at) VALUES(?,?,?,?)`,
		planID, string(prior), reason, now()); err != nil {
		return err
	}
	next, _ := json.Marshal(steps)
	_, err = d.db.Exec(`UPDATE procedures SET steps=?, updated_at=? WHERE project_id=? AND id=?`,
		string(next), now(), projectID, planID)
	return err
}

// PlanRevisions lists a plan's amendment chain, oldest first.
func (d *DB) PlanRevisions(planID int64) ([]PlanRevision, error) {
	rows, err := d.db.Query(`SELECT id,plan_id,steps,reason,created_at FROM plan_revisions WHERE plan_id=? ORDER BY id`, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PlanRevision{}
	for rows.Next() {
		var r PlanRevision
		var steps string
		if err := rows.Scan(&r.ID, &r.PlanID, &steps, &r.Reason, &r.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(steps), &r.Steps)
		if r.Steps == nil {
			r.Steps = []ProcedureStep{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- LLM calls ----

type Call struct {
	ID              int64           `json:"id"`
	ProjectID       string          `json:"project_id"`
	ThreadID        string          `json:"thread_id"`
	RunID           string          `json:"run_id"`
	Agent           string          `json:"agent"`
	Profile         string          `json:"profile"`
	Model           string          `json:"model"`
	Request         json.RawMessage `json:"request,omitempty"`
	Response        json.RawMessage `json:"response,omitempty"`
	InputTokens     int             `json:"input_tokens"`
	OutputTokens    int             `json:"output_tokens"`
	CacheReadTokens int             `json:"cache_read_tokens"`
	CostUSD         float64         `json:"cost_usd"`
	DurationMS      int64           `json:"duration_ms"`
	RecoveredCalls  int             `json:"recovered_calls"`
	Error           string          `json:"error"`
	CreatedAt       int64           `json:"created_at"`
}

func (d *DB) AddCall(c *Call) error {
	c.CreatedAt = now()
	res, err := d.db.Exec(`INSERT INTO llm_calls(project_id,thread_id,run_id,agent,profile,model,request,response,input_tokens,output_tokens,cache_read_tokens,cost_usd,duration_ms,recovered_calls,error,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ProjectID, c.ThreadID, c.RunID, c.Agent, c.Profile, c.Model, string(c.Request), string(c.Response),
		c.InputTokens, c.OutputTokens, c.CacheReadTokens, c.CostUSD, c.DurationMS, c.RecoveredCalls, c.Error, c.CreatedAt)
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	return nil
}

// Calls lists call summaries (no bodies) for a thread, or a project when threadID is empty.
func (d *DB) Calls(projectID, threadID string) ([]Call, error) {
	q := `SELECT id,project_id,thread_id,run_id,agent,profile,model,input_tokens,output_tokens,cache_read_tokens,cost_usd,duration_ms,recovered_calls,error,created_at FROM llm_calls WHERE project_id=?`
	args := []any{projectID}
	if threadID != "" {
		q += ` AND thread_id=?`
		args = append(args, threadID)
	}
	rows, err := d.db.Query(q+` ORDER BY id DESC LIMIT 500`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Call{}
	for rows.Next() {
		var c Call
		if err := rows.Scan(&c.ID, &c.ProjectID, &c.ThreadID, &c.RunID, &c.Agent, &c.Profile, &c.Model, &c.InputTokens, &c.OutputTokens, &c.CacheReadTokens, &c.CostUSD, &c.DurationMS, &c.RecoveredCalls, &c.Error, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (d *DB) Call(id int64) (Call, error) {
	var c Call
	var req, resp string
	err := d.db.QueryRow(`SELECT id,project_id,thread_id,run_id,agent,profile,model,request,response,input_tokens,output_tokens,cache_read_tokens,cost_usd,duration_ms,recovered_calls,error,created_at FROM llm_calls WHERE id=?`, id).
		Scan(&c.ID, &c.ProjectID, &c.ThreadID, &c.RunID, &c.Agent, &c.Profile, &c.Model, &req, &resp, &c.InputTokens, &c.OutputTokens, &c.CacheReadTokens, &c.CostUSD, &c.DurationMS, &c.RecoveredCalls, &c.Error, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return c, fmt.Errorf("call %d not found", id)
	}
	c.Request, c.Response = json.RawMessage(req), json.RawMessage(resp)
	return c, err
}

// RunCost sums the cost of one run.
func (d *DB) RunCost(runID string) (float64, error) {
	var v sql.NullFloat64
	err := d.db.QueryRow(`SELECT SUM(cost_usd) FROM llm_calls WHERE run_id=?`, runID).Scan(&v)
	return v.Float64, err
}
