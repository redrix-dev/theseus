package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/redrix-dev/theseus/internal/inference"
)

// Inference authorization lives in the deployment's database, never in the
// config file: a config copied to another deployment carries a requested
// policy and no grant. Both tables are append-only by trigger, like evidence.
const inferenceSchema = `
CREATE TABLE IF NOT EXISTS inference_decisions (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  project_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  revision INTEGER NOT NULL,
  record TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS inference_decisions_project ON inference_decisions(project_id, seq);
CREATE TRIGGER IF NOT EXISTS inference_decisions_append_only_update BEFORE UPDATE ON inference_decisions
  BEGIN SELECT RAISE(ABORT, 'inference decisions are append-only'); END;
CREATE TRIGGER IF NOT EXISTS inference_decisions_append_only_delete BEFORE DELETE ON inference_decisions
  BEGIN SELECT RAISE(ABORT, 'inference decisions are append-only'); END;
CREATE TABLE IF NOT EXISTS inference_dispatches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  thread_id TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  agent TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL,
  profile TEXT NOT NULL,
  model TEXT NOT NULL,
  location TEXT NOT NULL DEFAULT '',
  destination TEXT NOT NULL,
  categories TEXT NOT NULL DEFAULT '[]',
  preset TEXT NOT NULL DEFAULT '',
  revision INTEGER NOT NULL DEFAULT 0,
  outcome TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS inference_dispatches_project ON inference_dispatches(project_id, id);
CREATE TRIGGER IF NOT EXISTS inference_dispatches_append_only_update BEFORE UPDATE ON inference_dispatches
  BEGIN SELECT RAISE(ABORT, 'the inference activity log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS inference_dispatches_append_only_delete BEFORE DELETE ON inference_dispatches
  BEGIN SELECT RAISE(ABORT, 'the inference activity log is append-only'); END;
`

// AddDecision records a decision. A project with an incident also gets a
// journal entry in the same transaction, so the incident journal and the
// decision log never disagree.
func (d *DB) AddDecision(dec *inference.Decision) error {
	rec, err := json.Marshal(dec)
	if err != nil {
		return err
	}
	return d.withTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO inference_decisions(id, project_id, kind, revision, record, created_at) VALUES(?,?,?,?,?,?)`,
			dec.ID, dec.ProjectID, dec.Kind, dec.Revision, string(rec), dec.At)
		if err != nil {
			return err
		}
		dec.Seq, _ = res.LastInsertId()
		var one int
		switch err := tx.QueryRow(`SELECT 1 FROM incidents WHERE project_id=?`, dec.ProjectID).Scan(&one); {
		case errors.Is(err, sql.ErrNoRows):
			return nil
		case err != nil:
			return err
		}
		return addJournal(tx, JournalEntry{
			ProjectID: dec.ProjectID, Actor: dec.Actor.ID, Kind: "inference_policy",
			From:   fmt.Sprintf("%s (revision %d)", dec.PrevPolicy.Preset, dec.PrevRevision),
			To:     fmt.Sprintf("%s (revision %d)", dec.Policy.Preset, dec.Revision),
			Reason: decisionSummary(dec),
		})
	})
}

func decisionSummary(d *inference.Decision) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s via %s", d.ID, d.Kind, d.Actor.Origin)
	if d.Kind == inference.KindRejected {
		fmt.Fprintf(&b, ": %s", d.Reason)
		return b.String()
	}
	if len(d.Policy.Providers) > 0 {
		fmt.Fprintf(&b, "; providers %s", strings.Join(d.Policy.Providers, ", "))
	}
	if d.Acknowledged {
		fmt.Fprintf(&b, "; acknowledged warning %s", d.WarningVersion)
	}
	if d.Justification != "" {
		fmt.Fprintf(&b, "; %s", d.Justification)
	}
	return b.String()
}

// LatestGrant is the authorization in force: the newest decision that was not
// a rejected attempt. nil means none was ever recorded (local devices only).
func (d *DB) LatestGrant(projectID string) (*inference.Grant, error) {
	var rec string
	err := d.db.QueryRow(`SELECT record FROM inference_decisions WHERE project_id=? AND kind<>? ORDER BY seq DESC LIMIT 1`,
		projectID, inference.KindRejected).Scan(&rec)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var dec inference.Decision
	if err := json.Unmarshal([]byte(rec), &dec); err != nil {
		return nil, err
	}
	return dec.Grant(), nil
}

// Decisions lists a project's decision history, newest first.
func (d *DB) Decisions(projectID string, limit int) ([]inference.Decision, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.db.Query(`SELECT seq, record FROM inference_decisions WHERE project_id=? ORDER BY seq DESC LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []inference.Decision{}
	for rows.Next() {
		var seq int64
		var rec string
		if err := rows.Scan(&seq, &rec); err != nil {
			return nil, err
		}
		var dec inference.Decision
		if err := json.Unmarshal([]byte(rec), &dec); err != nil {
			return nil, err
		}
		dec.Seq = seq
		out = append(out, dec)
	}
	return out, rows.Err()
}

// Dispatch is one HTTP attempt to a model provider: who, where, under which
// authorization, and what happened. It never holds request or response
// content; the Requests view keeps that separately and can be deleted with
// its thread, this log cannot.
type Dispatch struct {
	ID          int64                `json:"id"`
	ProjectID   string               `json:"project_id"`
	ThreadID    string               `json:"thread_id"`
	RunID       string               `json:"run_id"`
	Agent       string               `json:"agent"`
	Role        string               `json:"role"`
	Profile     string               `json:"profile"`
	Model       string               `json:"model"`
	Location    string               `json:"location"`
	Destination string               `json:"destination"`
	Categories  []inference.Category `json:"categories"`
	Preset      string               `json:"preset"`
	Revision    int64                `json:"revision"`
	Outcome     string               `json:"outcome"`
	Detail      string               `json:"detail"`
	CreatedAt   int64                `json:"created_at"`
}

// AddDispatch appends one attempt to the activity log.
func (d *DB) AddDispatch(x Dispatch) error {
	if x.Categories == nil {
		x.Categories = []inference.Category{}
	}
	cats, _ := json.Marshal(x.Categories)
	_, err := d.db.Exec(`INSERT INTO inference_dispatches(project_id, thread_id, run_id, agent, role, profile, model, location, destination, categories, preset, revision, outcome, detail, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		x.ProjectID, x.ThreadID, x.RunID, x.Agent, x.Role, x.Profile, x.Model, x.Location, x.Destination, string(cats), x.Preset, x.Revision, x.Outcome, x.Detail, now())
	return err
}

// Dispatches lists a project's attempts, newest first.
func (d *DB) Dispatches(projectID string, limit int) ([]Dispatch, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := d.db.Query(`SELECT id, project_id, thread_id, run_id, agent, role, profile, model, location, destination, categories, preset, revision, outcome, detail, created_at
		FROM inference_dispatches WHERE project_id=? ORDER BY id DESC LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Dispatch{}
	for rows.Next() {
		var x Dispatch
		var cats string
		if err := rows.Scan(&x.ID, &x.ProjectID, &x.ThreadID, &x.RunID, &x.Agent, &x.Role, &x.Profile, &x.Model, &x.Location, &x.Destination, &cats, &x.Preset, &x.Revision, &x.Outcome, &x.Detail, &x.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(cats), &x.Categories)
		out = append(out, x)
	}
	return out, rows.Err()
}
