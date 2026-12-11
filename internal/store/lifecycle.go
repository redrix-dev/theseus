package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The incident lifecycle beyond INVESTIGATE: incremental collection, WATCH
// definitions with their cursors, hits and escalations, remediation actions
// reported by responders, verification outcomes, and operator notes.
//
// Every write here commits together with its journal entry. The rows that are
// history (hits, remediations, verifications, notes) are append-only by
// trigger, like the evidence records and the journal.
const lifecycleSchema = `
CREATE TABLE IF NOT EXISTS collectors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  source_name TEXT NOT NULL,
  format TEXT NOT NULL,
  path TEXT NOT NULL,
  offset INTEGER NOT NULL DEFAULT 0,
  lines INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  last_poll_at INTEGER NOT NULL DEFAULT 0,
  last_success_at INTEGER NOT NULL DEFAULT 0,
  last_new_at INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  UNIQUE(project_id, source_name)
);
CREATE TABLE IF NOT EXISTS watches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  name TEXT NOT NULL,
  indicators TEXT NOT NULL,
  critical_sources TEXT NOT NULL DEFAULT '[]',
  max_silence_sec INTEGER NOT NULL DEFAULT 0,
  interval_sec INTEGER NOT NULL DEFAULT 60,
  expires_at INTEGER NOT NULL DEFAULT 0,
  max_wakes INTEGER NOT NULL DEFAULT 0,
  wakes_used INTEGER NOT NULL DEFAULT 0,
  auto_wake INTEGER NOT NULL DEFAULT 0,
  thread_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  cursor INTEGER NOT NULL DEFAULT 0,
  journal_cursor INTEGER NOT NULL DEFAULT 0,
  outage TEXT NOT NULL DEFAULT '[]',
  scanned INTEGER NOT NULL DEFAULT 0,
  last_run_at INTEGER NOT NULL DEFAULT 0,
  last_success_at INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  UNIQUE(project_id, name)
);
CREATE TABLE IF NOT EXISTS watch_hits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  watch_id INTEGER NOT NULL,
  indicator TEXT NOT NULL,
  evidence_id TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  time_ms INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  UNIQUE(watch_id, indicator, evidence_id)
);
CREATE TABLE IF NOT EXISTS escalations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  watch_id INTEGER NOT NULL,
  condition TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT '[]',
  hosts TEXT NOT NULL DEFAULT '[]',
  detail TEXT NOT NULL DEFAULT '',
  wake_status TEXT NOT NULL DEFAULT 'not_requested',
  thread_id TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS remediations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  action TEXT NOT NULL,
  targets TEXT NOT NULL,
  identities TEXT NOT NULL DEFAULT '[]',
  performed_at INTEGER NOT NULL,
  performed_by TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  criteria TEXT NOT NULL,
  window_sec INTEGER NOT NULL,
  registered_by TEXT NOT NULL,
  registered_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  remediation_id INTEGER NOT NULL,
  outcome TEXT NOT NULL,
  detail TEXT NOT NULL,
  evaluated_by TEXT NOT NULL,
  evaluated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 0,
  disruptive INTEGER NOT NULL DEFAULT 0,
  text TEXT NOT NULL,
  author TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS watch_hits_append_only_update BEFORE UPDATE ON watch_hits BEGIN SELECT RAISE(ABORT, 'watch hits are append-only'); END;
CREATE TRIGGER IF NOT EXISTS watch_hits_append_only_delete BEFORE DELETE ON watch_hits BEGIN SELECT RAISE(ABORT, 'watch hits are append-only'); END;
CREATE TRIGGER IF NOT EXISTS remediations_append_only_update BEFORE UPDATE ON remediations BEGIN SELECT RAISE(ABORT, 'remediation records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS remediations_append_only_delete BEFORE DELETE ON remediations BEGIN SELECT RAISE(ABORT, 'remediation records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS verifications_append_only_update BEFORE UPDATE ON verifications BEGIN SELECT RAISE(ABORT, 'verification history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS verifications_append_only_delete BEFORE DELETE ON verifications BEGIN SELECT RAISE(ABORT, 'verification history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS incident_notes_append_only_update BEFORE UPDATE ON incident_notes BEGIN SELECT RAISE(ABORT, 'incident notes are append-only'); END;
CREATE TRIGGER IF NOT EXISTS incident_notes_append_only_delete BEFORE DELETE ON incident_notes BEGIN SELECT RAISE(ABORT, 'incident notes are append-only'); END;
`

func jsonStr(v any) string { b, _ := json.Marshal(v); return string(b) }

func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

// ---- collectors ----------------------------------------------------------

// Collector reads a growing line-oriented file inside the inbox, from the
// byte offset it reached last time. The offset and the records it produced
// commit in one transaction, so a crash between polls neither loses nor
// repeats a line.
type Collector struct {
	ID            int64  `json:"id"`
	ProjectID     string `json:"project_id"`
	Source        string `json:"source"`
	Format        string `json:"format"`
	Path          string `json:"path"` // relative to the inbox root
	Offset        int64  `json:"offset"`
	Lines         int64  `json:"lines"`
	Status        string `json:"status"` // active | paused | cancelled
	LastPollAt    int64  `json:"last_poll_at"`
	LastSuccessAt int64  `json:"last_success_at"`
	LastNewAt     int64  `json:"last_new_at"`
	LastError     string `json:"last_error"`
	CreatedAt     int64  `json:"created_at"`
}

const collectorCols = `id, project_id, source_name, format, path, offset, lines, status, last_poll_at, last_success_at, last_new_at, last_error, created_at`

func scanCollector(sc interface{ Scan(...any) error }) (Collector, error) {
	var c Collector
	err := sc.Scan(&c.ID, &c.ProjectID, &c.Source, &c.Format, &c.Path, &c.Offset, &c.Lines, &c.Status, &c.LastPollAt, &c.LastSuccessAt, &c.LastNewAt, &c.LastError, &c.CreatedAt)
	return c, err
}

// CreateCollector creates the collector and its (empty) evidence source, and
// optionally grants the source, in one transaction.
func (d *DB) CreateCollector(c Collector, notes string, grant bool, actor, reason string) (Collector, error) {
	if strings.TrimSpace(reason) == "" {
		return c, errors.New("creating a collector needs a reason")
	}
	err := d.withTx(func(tx *sql.Tx) error {
		t := now()
		if _, err := tx.Exec(`INSERT INTO ev_sources(project_id, name, format, acquisition, file_name, notes, created_at) VALUES(?,?,?,?,?,?,?)`,
			c.ProjectID, c.Source, c.Format, "collect:tail", c.Path, notes, t); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return fmt.Errorf("a source named %q already exists in this project", c.Source)
			}
			return err
		}
		r, err := tx.Exec(`INSERT INTO collectors(project_id, source_name, format, path, status, created_at) VALUES(?,?,?,?,'active',?)`, c.ProjectID, c.Source, c.Format, c.Path, t)
		if err != nil {
			return err
		}
		c.ID, _ = r.LastInsertId()
		c.Status, c.CreatedAt = "active", t
		in, err := ensureIncident(tx, c.ProjectID, actor)
		if err != nil {
			return err
		}
		if err := addJournal(tx, JournalEntry{ProjectID: c.ProjectID, Actor: actor, Kind: "collector", To: "active", Reason: fmt.Sprintf("collector %d tails %s (%s) into source %s: %s", c.ID, c.Path, c.Format, c.Source, reason)}); err != nil {
			return err
		}
		if grant && !containsFold(in.Scope.Sources, c.Source) {
			prev := scopeJSON(in.Scope)
			in.Scope.Sources = append(in.Scope.Sources, c.Source)
			next := scopeJSON(in.Scope)
			if _, err := tx.Exec(`UPDATE incidents SET scope=?, updated_at=? WHERE project_id=?`, next, now(), c.ProjectID); err != nil {
				return err
			}
			return addJournal(tx, JournalEntry{ProjectID: c.ProjectID, Actor: actor, Kind: "scope", From: prev, To: next, Reason: "source " + c.Source + " granted at collector creation"})
		}
		return nil
	})
	return c, err
}

// Collectors lists a project's collectors.
func (d *DB) Collectors(projectID string) ([]Collector, error) {
	rows, err := d.db.Query(`SELECT `+collectorCols+` FROM collectors WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Collector{}
	for rows.Next() {
		c, err := scanCollector(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CollectorFor returns the collector feeding a source, if any.
func (d *DB) CollectorFor(projectID, source string) (Collector, bool, error) {
	c, err := scanCollector(d.db.QueryRow(`SELECT `+collectorCols+` FROM collectors WHERE project_id=? AND lower(source_name)=lower(?)`, projectID, source))
	if errors.Is(err, sql.ErrNoRows) {
		return Collector{}, false, nil
	}
	return c, err == nil, err
}

var collectorTransitions = map[string][]string{"active": {"paused", "cancelled"}, "paused": {"active", "cancelled"}}

// SetCollectorStatus pauses, resumes or cancels a collector. Cancelled is final.
func (d *DB) SetCollectorStatus(projectID string, id int64, status, actor, reason string) (Collector, error) {
	if strings.TrimSpace(reason) == "" {
		return Collector{}, errors.New("a collector status change needs a reason")
	}
	var c Collector
	err := d.withTx(func(tx *sql.Tx) error {
		var err error
		c, err = scanCollector(tx.QueryRow(`SELECT `+collectorCols+` FROM collectors WHERE project_id=? AND id=?`, projectID, id))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("no collector %d in this project", id)
		}
		if err != nil {
			return err
		}
		if !contains(collectorTransitions[c.Status], status) {
			return fmt.Errorf("a %s collector cannot become %s", c.Status, status)
		}
		if _, err := tx.Exec(`UPDATE collectors SET status=? WHERE id=?`, status, id); err != nil {
			return err
		}
		from := c.Status
		c.Status = status
		return addJournal(tx, JournalEntry{ProjectID: projectID, Actor: actor, Kind: "collector", From: from, To: status, Reason: fmt.Sprintf("collector %d (%s): %s", id, c.Source, reason)})
	})
	return c, err
}

// CollectResult is one poll's outcome, committed by CommitCollect.
type CollectResult struct {
	NewOffset int64
	NewLines  int64
	Records   []EvRecord
	Rejected  []Rejected
	Err       string // non-empty: the poll failed; nothing else is applied
	At        int64
}

// CommitCollect applies a poll: new records (deduplicated by digest across
// the project), the source's counters, and the collector's offset, health and
// timestamps, in one transaction. A failed poll records only its error: the
// offset does not move, so the next poll retries the same bytes.
func (d *DB) CommitCollect(c Collector, res CollectResult) (added int, err error) {
	err = d.withTx(func(tx *sql.Tx) error {
		cur, err := scanCollector(tx.QueryRow(`SELECT `+collectorCols+` FROM collectors WHERE id=?`, c.ID))
		if err != nil {
			return err
		}
		if cur.Offset != c.Offset {
			return fmt.Errorf("collector %d moved since it was read (offset %d, expected %d); not applied", c.ID, cur.Offset, c.Offset)
		}
		if res.Err != "" {
			_, err := tx.Exec(`UPDATE collectors SET last_poll_at=?, last_error=? WHERE id=?`, res.At, res.Err, c.ID)
			if err == nil && cur.LastError != res.Err {
				err = addJournal(tx, JournalEntry{ProjectID: c.ProjectID, Actor: "collector", Kind: "source_health", From: healthWord(cur.LastError), To: "unavailable", Reason: fmt.Sprintf("collector %d (%s): %s", c.ID, c.Source, res.Err)})
			}
			return err
		}
		var src EvSource
		var rej string
		if err := tx.QueryRow(`SELECT id, name, records, duplicates, rejected, time_min, time_max, untimed FROM ev_sources WHERE project_id=? AND name=?`, c.ProjectID, c.Source).
			Scan(&src.ID, &src.Name, &src.Records, &src.Duplicates, &rej, &src.TimeMin, &src.TimeMax, &src.Untimed); err != nil {
			return fmt.Errorf("collector %d: source %s: %w", c.ID, c.Source, err)
		}
		_ = json.Unmarshal([]byte(rej), &src.Rejected)
		var seq int64
		_ = tx.QueryRow(`SELECT COALESCE(MAX(seq),0) FROM ev_records WHERE source_id=?`, src.ID).Scan(&seq)
		for _, rec := range res.Records {
			var existing string
			e := tx.QueryRow(`SELECT evidence_id FROM ev_records WHERE project_id=? AND sha256=? LIMIT 1`, c.ProjectID, rec.SHA256).Scan(&existing)
			if e == nil {
				src.Duplicates++
				continue
			}
			if !errors.Is(e, sql.ErrNoRows) {
				return e
			}
			seq++
			rec.ProjectID, rec.SourceID, rec.Seq, rec.IngestedAt = c.ProjectID, src.ID, seq, res.At
			rec.EvidenceID = fmt.Sprintf("ev:%s:%d", src.Name, seq)
			if err := insertRecord(tx, rec); err != nil {
				return err
			}
			added++
			src.Records++
			if rec.TimeMS == 0 {
				src.Untimed++
			} else {
				if src.TimeMin == 0 || rec.TimeMS < src.TimeMin {
					src.TimeMin = rec.TimeMS
				}
				src.TimeMax = max(src.TimeMax, rec.TimeMS)
			}
		}
		src.Rejected = append(src.Rejected, res.Rejected...)
		if len(src.Rejected) > 1000 {
			src.Rejected = src.Rejected[len(src.Rejected)-1000:]
		}
		if _, err := tx.Exec(`UPDATE ev_sources SET records=?, duplicates=?, rejected=?, time_min=?, time_max=?, untimed=? WHERE id=?`,
			src.Records, src.Duplicates, jsonStr(nonNilRejected(src.Rejected)), src.TimeMin, src.TimeMax, src.Untimed, src.ID); err != nil {
			return err
		}
		lastNew := cur.LastNewAt
		if added > 0 {
			lastNew = res.At
		}
		if _, err := tx.Exec(`UPDATE collectors SET offset=?, lines=?, last_poll_at=?, last_success_at=?, last_new_at=?, last_error='' WHERE id=?`,
			res.NewOffset, res.NewLines, res.At, res.At, lastNew, c.ID); err != nil {
			return err
		}
		if cur.LastError != "" {
			if err := addJournal(tx, JournalEntry{ProjectID: c.ProjectID, Actor: "collector", Kind: "source_health", From: "unavailable", To: "available", Reason: fmt.Sprintf("collector %d (%s) recovered", c.ID, c.Source)}); err != nil {
				return err
			}
		}
		if added > 0 || len(res.Rejected) > 0 {
			return addJournal(tx, JournalEntry{ProjectID: c.ProjectID, Actor: "collector", Kind: "collect", To: c.Source,
				Reason: fmt.Sprintf("collector %d read %s bytes %d-%d: %d new records, %d rejected", c.ID, c.Path, c.Offset, res.NewOffset, added, len(res.Rejected))})
		}
		return nil
	})
	return added, err
}

func nonNilRejected(r []Rejected) []Rejected {
	if r == nil {
		return []Rejected{}
	}
	return r
}

func healthWord(lastErr string) string {
	if lastErr == "" {
		return "available"
	}
	return "unavailable"
}

func insertRecord(tx *sql.Tx, rec EvRecord) error {
	if rec.TimeConfidence == "" {
		rec.TimeConfidence = "absent"
	}
	_, err := tx.Exec(`INSERT INTO ev_records(project_id, source_id, evidence_id, seq, raw_ref, raw, sha256, provider, event_code, original_id,
		event_time, time_ms, time_confidence, host, user_name, pid, ppid, image, command_line, parent_image, parent_command_line,
		file_path, file_hash, src_ip, src_port, dst_ip, dst_port, dst_host, registry_key, category, ingested_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		rec.ProjectID, rec.SourceID, rec.EvidenceID, rec.Seq, rec.RawRef, rec.Raw, rec.SHA256, rec.Provider, rec.EventCode, rec.OriginalID,
		rec.EventTime, rec.TimeMS, rec.TimeConfidence, rec.Host, rec.User, rec.PID, rec.PPID, rec.Image, rec.CommandLine, rec.ParentImage, rec.ParentCommandLine,
		rec.FilePath, rec.FileHash, rec.SrcIP, rec.SrcPort, rec.DstIP, rec.DstPort, rec.DstHost, rec.RegistryKey, rec.Category, rec.IngestedAt)
	return err
}

// LastIngestAt is the newest ingestion time of any record in a source (0 if none).
func (d *DB) LastIngestAt(projectID, source string) (int64, error) {
	var t int64
	err := d.db.QueryRow(`SELECT COALESCE(MAX(r.ingested_at),0) FROM ev_records r JOIN ev_sources s ON s.id=r.source_id WHERE r.project_id=? AND lower(s.name)=lower(?)`, projectID, source).Scan(&t)
	return t, err
}

// MaxRecordID is the newest record row id in a project (the watch watermark).
func (d *DB) MaxRecordID(projectID string) (int64, error) {
	var id int64
	err := d.db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM ev_records WHERE project_id=?`, projectID).Scan(&id)
	return id, err
}

// RecordsAfter returns up to limit records with row id above afterID, in id
// order, joined with their source names. It is the watch's incremental read.
func (d *DB) RecordsAfter(projectID string, afterID int64, limit int) ([]EvRecord, error) {
	rows, err := d.db.Query(`SELECT `+evColumns+` FROM ev_records r JOIN ev_sources s ON s.id=r.source_id WHERE r.project_id=? AND r.id>? ORDER BY r.id LIMIT ?`, projectID, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EvRecord{}
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- watches -------------------------------------------------------------

// Indicator is one deterministic match condition. Every set field must match
// (case-insensitive; *Like fields are substrings).
type Indicator struct {
	Name         string `json:"name"`
	Host         string `json:"host,omitempty"`
	User         string `json:"user,omitempty"`
	Category     string `json:"category,omitempty"`
	EventCode    string `json:"event_code,omitempty"`
	ImageLike    string `json:"image_like,omitempty"`
	CommandLike  string `json:"command_like,omitempty"`
	FileLike     string `json:"file_like,omitempty"`
	RegistryLike string `json:"registry_like,omitempty"`
	DstIP        string `json:"dst_ip,omitempty"`
	DstPort      string `json:"dst_port,omitempty"`
}

// Watch is a persistent monitoring definition. It is evaluated by code, never
// by a model: a model is only woken, with evidence ids, when an escalation
// condition holds.
type Watch struct {
	ID              int64       `json:"id"`
	ProjectID       string      `json:"project_id"`
	Name            string      `json:"name"`
	Indicators      []Indicator `json:"indicators"`
	CriticalSources []string    `json:"critical_sources"`
	MaxSilenceSec   int64       `json:"max_silence_sec"`
	IntervalSec     int64       `json:"interval_sec"`
	ExpiresAt       int64       `json:"expires_at"` // unix ms; 0 = never
	MaxWakes        int         `json:"max_wakes"`
	WakesUsed       int         `json:"wakes_used"`
	AutoWake        bool        `json:"auto_wake"`
	ThreadID        string      `json:"thread_id"`
	Status          string      `json:"status"` // active | paused | cancelled | expired
	Cursor          int64       `json:"cursor"` // last ev_records row id evaluated
	JournalCursor   int64       `json:"journal_cursor"`
	Outage          []string    `json:"outage"` // critical sources currently unavailable
	Scanned         int64       `json:"scanned"`
	LastRunAt       int64       `json:"last_run_at"`
	LastSuccessAt   int64       `json:"last_success_at"`
	LastError       string      `json:"last_error"`
	CreatedAt       int64       `json:"created_at"`
}

const watchCols = `id, project_id, name, indicators, critical_sources, max_silence_sec, interval_sec, expires_at, max_wakes, wakes_used, auto_wake, thread_id, status, cursor, journal_cursor, outage, scanned, last_run_at, last_success_at, last_error, created_at`

func scanWatch(sc interface{ Scan(...any) error }) (Watch, error) {
	var w Watch
	var ind, crit, outage string
	var auto int
	err := sc.Scan(&w.ID, &w.ProjectID, &w.Name, &ind, &crit, &w.MaxSilenceSec, &w.IntervalSec, &w.ExpiresAt, &w.MaxWakes, &w.WakesUsed, &auto, &w.ThreadID, &w.Status, &w.Cursor, &w.JournalCursor, &outage, &w.Scanned, &w.LastRunAt, &w.LastSuccessAt, &w.LastError, &w.CreatedAt)
	_ = json.Unmarshal([]byte(ind), &w.Indicators)
	_ = json.Unmarshal([]byte(crit), &w.CriticalSources)
	_ = json.Unmarshal([]byte(outage), &w.Outage)
	w.AutoWake = auto == 1
	w.CriticalSources, w.Outage = nonNil(w.CriticalSources), nonNil(w.Outage)
	if w.Indicators == nil {
		w.Indicators = []Indicator{}
	}
	return w, err
}

// CreateWatch stores a watch. fromStart evaluates every record already held;
// otherwise the watch starts at the current watermark and sees only evidence
// that arrives after it.
func (d *DB) CreateWatch(w Watch, fromStart bool, actor, reason string) (Watch, error) {
	if strings.TrimSpace(reason) == "" {
		return w, errors.New("creating a watch needs a reason")
	}
	err := d.withTx(func(tx *sql.Tx) error {
		if _, err := ensureIncident(tx, w.ProjectID, actor); err != nil {
			return err
		}
		if !fromStart {
			if err := tx.QueryRow(`SELECT COALESCE(MAX(id),0) FROM ev_records WHERE project_id=?`, w.ProjectID).Scan(&w.Cursor); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(`SELECT COALESCE(MAX(id),0) FROM incident_journal WHERE project_id=?`, w.ProjectID).Scan(&w.JournalCursor); err != nil {
			return err
		}
		w.Status, w.CreatedAt = "active", now()
		auto := 0
		if w.AutoWake {
			auto = 1
		}
		r, err := tx.Exec(`INSERT INTO watches(project_id, name, indicators, critical_sources, max_silence_sec, interval_sec, expires_at, max_wakes, auto_wake, thread_id, status, cursor, journal_cursor, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, w.ProjectID, w.Name, jsonStr(w.Indicators), jsonStr(nonNil(w.CriticalSources)), w.MaxSilenceSec, w.IntervalSec, w.ExpiresAt, w.MaxWakes, auto, w.ThreadID, w.Status, w.Cursor, w.JournalCursor, w.CreatedAt)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return fmt.Errorf("a watch named %q already exists", w.Name)
			}
			return err
		}
		w.ID, _ = r.LastInsertId()
		w.CriticalSources, w.Outage = nonNil(w.CriticalSources), []string{}
		return addJournal(tx, JournalEntry{ProjectID: w.ProjectID, Actor: actor, Kind: "watch", To: "active",
			Reason: fmt.Sprintf("watch %d %q created (%d indicators, cursor %d): %s", w.ID, w.Name, len(w.Indicators), w.Cursor, reason)})
	})
	return w, err
}

// Watches lists a project's watches.
func (d *DB) Watches(projectID string) ([]Watch, error) {
	rows, err := d.db.Query(`SELECT `+watchCols+` FROM watches WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Watch{}
	for rows.Next() {
		w, err := scanWatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// Watch reads one watch.
func (d *DB) Watch(projectID string, id int64) (Watch, error) {
	w, err := scanWatch(d.db.QueryRow(`SELECT `+watchCols+` FROM watches WHERE project_id=? AND id=?`, projectID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return w, fmt.Errorf("no watch %d in this project", id)
	}
	return w, err
}

var watchTransitions = map[string][]string{"active": {"paused", "cancelled", "expired"}, "paused": {"active", "cancelled", "expired"}}

// SetWatchStatus pauses, resumes, cancels or expires a watch. Cancelled and
// expired are final.
func (d *DB) SetWatchStatus(projectID string, id int64, status, actor, reason string) (Watch, error) {
	if strings.TrimSpace(reason) == "" {
		return Watch{}, errors.New("a watch status change needs a reason")
	}
	var w Watch
	err := d.withTx(func(tx *sql.Tx) error {
		var err error
		w, err = scanWatch(tx.QueryRow(`SELECT `+watchCols+` FROM watches WHERE project_id=? AND id=?`, projectID, id))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("no watch %d in this project", id)
		}
		if err != nil {
			return err
		}
		if !contains(watchTransitions[w.Status], status) {
			return fmt.Errorf("a %s watch cannot become %s", w.Status, status)
		}
		if _, err := tx.Exec(`UPDATE watches SET status=? WHERE id=?`, status, id); err != nil {
			return err
		}
		from := w.Status
		w.Status = status
		return addJournal(tx, JournalEntry{ProjectID: projectID, Actor: actor, Kind: "watch", From: from, To: status, Reason: fmt.Sprintf("watch %d %q: %s", id, w.Name, reason)})
	})
	return w, err
}

// WatchHit is one record matching one indicator of one watch.
type WatchHit struct {
	ID         int64  `json:"id"`
	WatchID    int64  `json:"watch_id"`
	Indicator  string `json:"indicator"`
	EvidenceID string `json:"evidence_id"`
	Host       string `json:"host"`
	TimeMS     int64  `json:"time_ms"`
	CreatedAt  int64  `json:"created_at"`
}

// Escalation is a defined condition that held during a watch run.
type Escalation struct {
	ID         int64    `json:"id"`
	ProjectID  string   `json:"project_id"`
	WatchID    int64    `json:"watch_id"`
	Condition  string   `json:"condition"`
	Evidence   []string `json:"evidence"`
	Hosts      []string `json:"hosts"`
	Detail     string   `json:"detail"`
	WakeStatus string   `json:"wake_status"` // not_requested | woken | wake_failed: … | budget_exhausted
	ThreadID   string   `json:"thread_id"`
	CreatedAt  int64    `json:"created_at"`
}

// WatchRun is everything one evaluation decided, committed atomically.
type WatchRun struct {
	Hits          []WatchHit
	Escalations   []Escalation
	Cursor        int64
	JournalCursor int64
	Outage        []string
	Scanned       int64
	Status        string // "" keeps the status; "expired" expires it
	Err           string
	At            int64
	Notes         []JournalEntry // extra journal entries (outage transitions, expiry)
}

// CommitWatchRun applies a run: hits (a hit already recorded is skipped, so a
// re-run after a crash cannot duplicate one), escalations, the cursor and the
// health state, and the journal, in one transaction. It returns the
// escalations it stored, with ids.
func (d *DB) CommitWatchRun(w Watch, run WatchRun) ([]Escalation, error) {
	var stored []Escalation
	err := d.withTx(func(tx *sql.Tx) error {
		var cur int64
		var status string
		if err := tx.QueryRow(`SELECT cursor, status FROM watches WHERE id=?`, w.ID).Scan(&cur, &status); err != nil {
			return err
		}
		if cur != w.Cursor {
			return fmt.Errorf("watch %d moved since it was read (cursor %d, expected %d); run not applied", w.ID, cur, w.Cursor)
		}
		if run.Err != "" {
			_, err := tx.Exec(`UPDATE watches SET last_run_at=?, last_error=? WHERE id=?`, run.At, run.Err, w.ID)
			return err
		}
		for _, h := range run.Hits {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO watch_hits(project_id, watch_id, indicator, evidence_id, host, time_ms, created_at) VALUES(?,?,?,?,?,?,?)`,
				w.ProjectID, w.ID, h.Indicator, h.EvidenceID, h.Host, h.TimeMS, run.At); err != nil {
				return err
			}
		}
		for _, e := range run.Escalations {
			e.ProjectID, e.WatchID, e.CreatedAt, e.WakeStatus = w.ProjectID, w.ID, run.At, "not_requested"
			e.Evidence, e.Hosts = nonNil(e.Evidence), nonNil(e.Hosts)
			r, err := tx.Exec(`INSERT INTO escalations(project_id, watch_id, condition, evidence, hosts, detail, wake_status, created_at) VALUES(?,?,?,?,?,?,?,?)`,
				e.ProjectID, e.WatchID, e.Condition, jsonStr(e.Evidence), jsonStr(e.Hosts), e.Detail, e.WakeStatus, e.CreatedAt)
			if err != nil {
				return err
			}
			e.ID, _ = r.LastInsertId()
			if err := addJournal(tx, JournalEntry{ProjectID: w.ProjectID, Actor: fmt.Sprintf("watch:%d", w.ID), Kind: "escalation", To: e.Condition, Evidence: e.Evidence, Reason: e.Detail}); err != nil {
				return err
			}
			stored = append(stored, e)
		}
		for _, n := range run.Notes {
			n.ProjectID = w.ProjectID
			if err := addJournal(tx, n); err != nil {
				return err
			}
		}
		newStatus := status
		if run.Status != "" && contains(watchTransitions[status], run.Status) {
			newStatus = run.Status
		}
		_, err := tx.Exec(`UPDATE watches SET cursor=?, journal_cursor=?, outage=?, scanned=scanned+?, last_run_at=?, last_success_at=?, last_error='', status=? WHERE id=?`,
			run.Cursor, run.JournalCursor, jsonStr(nonNil(run.Outage)), run.Scanned, run.At, run.At, newStatus, w.ID)
		return err
	})
	return stored, err
}

// WatchHits lists a watch's hits, oldest first.
func (d *DB) WatchHits(projectID string, watchID int64) ([]WatchHit, error) {
	q := `SELECT id, watch_id, indicator, evidence_id, host, time_ms, created_at FROM watch_hits WHERE project_id=?`
	args := []any{projectID}
	if watchID > 0 {
		q += ` AND watch_id=?`
		args = append(args, watchID)
	}
	rows, err := d.db.Query(q+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WatchHit{}
	for rows.Next() {
		var h WatchHit
		if err := rows.Scan(&h.ID, &h.WatchID, &h.Indicator, &h.EvidenceID, &h.Host, &h.TimeMS, &h.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// IndicatorSeen reports whether a watch already recorded a hit for an indicator.
func (d *DB) IndicatorSeen(watchID int64, indicator string) (bool, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM watch_hits WHERE watch_id=? AND indicator=?`, watchID, indicator).Scan(&n)
	return n > 0, err
}

// Escalations lists a project's escalations, oldest first.
func (d *DB) Escalations(projectID string) ([]Escalation, error) {
	rows, err := d.db.Query(`SELECT id, project_id, watch_id, condition, evidence, hosts, detail, wake_status, thread_id, created_at FROM escalations WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Escalation{}
	for rows.Next() {
		var e Escalation
		var ev, hosts string
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.WatchID, &e.Condition, &ev, &hosts, &e.Detail, &e.WakeStatus, &e.ThreadID, &e.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ev), &e.Evidence)
		_ = json.Unmarshal([]byte(hosts), &e.Hosts)
		e.Evidence, e.Hosts = nonNil(e.Evidence), nonNil(e.Hosts)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ClaimWake reserves one wake from a watch's budget for an escalation. It
// fails, and records budget_exhausted on the escalation, when none is left.
func (d *DB) ClaimWake(w Watch, escID int64) (bool, error) {
	ok := false
	err := d.withTx(func(tx *sql.Tx) error {
		var used, maxW int
		if err := tx.QueryRow(`SELECT wakes_used, max_wakes FROM watches WHERE id=?`, w.ID).Scan(&used, &maxW); err != nil {
			return err
		}
		if used >= maxW {
			_, err := tx.Exec(`UPDATE escalations SET wake_status='budget_exhausted' WHERE id=?`, escID)
			if err == nil {
				err = addJournal(tx, JournalEntry{ProjectID: w.ProjectID, Actor: fmt.Sprintf("watch:%d", w.ID), Kind: "wake", To: "budget_exhausted", Reason: fmt.Sprintf("escalation %d not woken: %d of %d wakes used", escID, used, maxW)})
			}
			return err
		}
		if _, err := tx.Exec(`UPDATE watches SET wakes_used=wakes_used+1 WHERE id=?`, w.ID); err != nil {
			return err
		}
		ok = true
		return nil
	})
	return ok, err
}

// RecordWake stores the outcome of waking an investigation for an escalation.
func (d *DB) RecordWake(w Watch, escID int64, threadID, status string) error {
	return d.withTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE escalations SET wake_status=?, thread_id=? WHERE id=?`, status, threadID, escID); err != nil {
			return err
		}
		return addJournal(tx, JournalEntry{ProjectID: w.ProjectID, Actor: fmt.Sprintf("watch:%d", w.ID), Kind: "wake", To: status, Reason: fmt.Sprintf("escalation %d, thread %s", escID, threadID)})
	})
}

// AffectedHosts are the hosts of records cited by verified observed claims:
// what the investigation has established, not what anyone suspects.
func (d *DB) AffectedHosts(projectID string) ([]string, error) {
	rows, err := d.db.Query(`SELECT DISTINCT r.host FROM claims c JOIN ev_records r ON r.project_id=c.project_id AND r.evidence_id=c.address
		WHERE c.project_id=? AND c.confidence='observed' AND c.evidence_verified=1 AND r.host!='' ORDER BY lower(r.host)`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// EstablishedRecords are the records cited by verified observed claims.
func (d *DB) EstablishedRecords(projectID string) ([]EvRecord, error) {
	rows, err := d.db.Query(`SELECT DISTINCT `+evColumns+` FROM claims c JOIN ev_records r ON r.project_id=c.project_id AND r.evidence_id=c.address JOIN ev_sources s ON s.id=r.source_id
		WHERE c.project_id=? AND c.confidence='observed' AND c.evidence_verified=1 ORDER BY r.id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EvRecord{}
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// JournalAfter lists journal entries with id above afterID.
func (d *DB) JournalAfter(projectID string, afterID int64) ([]JournalEntry, error) {
	all, err := d.Journal(projectID)
	if err != nil {
		return nil, err
	}
	out := []JournalEntry{}
	for _, e := range all {
		if e.ID > afterID {
			out = append(out, e)
		}
	}
	return out, nil
}

// ---- remediation and verification ----------------------------------------

// RemediationActions are the action kinds a responder can report. THESEUS
// performs none of them; it records that a responder said they happened.
var RemediationActions = []string{"host_isolated", "credentials_reset", "sessions_revoked", "software_patched", "files_removed", "persistence_removed", "services_restored", "other"}

// Criterion is one deterministic expectation after a remediation: an
// indicator that should be absent from the targets, or present (a control or
// service that should be observable).
type Criterion struct {
	Indicator Indicator `json:"indicator"`
	Expect    string    `json:"expect"` // absent | present
}

// Remediation is an action a responder reports having performed.
type Remediation struct {
	ID           int64       `json:"id"`
	ProjectID    string      `json:"project_id"`
	Action       string      `json:"action"`
	Targets      []string    `json:"targets"` // hosts
	Identities   []string    `json:"identities"`
	PerformedAt  int64       `json:"performed_at"` // unix ms, as reported
	PerformedBy  string      `json:"performed_by"`
	Note         string      `json:"note"`
	Criteria     []Criterion `json:"criteria"`
	WindowSec    int64       `json:"window_sec"` // observation window after PerformedAt
	RegisteredBy string      `json:"registered_by"`
	RegisteredAt int64       `json:"registered_at"`
}

// RegisterRemediation records a reported action. It is history: a correction
// is a new registration with a note, never an edit.
func (d *DB) RegisterRemediation(r Remediation) (Remediation, error) {
	err := d.withTx(func(tx *sql.Tx) error {
		if _, err := ensureIncident(tx, r.ProjectID, r.RegisteredBy); err != nil {
			return err
		}
		r.RegisteredAt = now()
		r.Targets, r.Identities = nonNil(r.Targets), nonNil(r.Identities)
		res, err := tx.Exec(`INSERT INTO remediations(project_id, action, targets, identities, performed_at, performed_by, note, criteria, window_sec, registered_by, registered_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			r.ProjectID, r.Action, jsonStr(r.Targets), jsonStr(r.Identities), r.PerformedAt, r.PerformedBy, r.Note, jsonStr(r.Criteria), r.WindowSec, r.RegisteredBy, r.RegisteredAt)
		if err != nil {
			return err
		}
		r.ID, _ = res.LastInsertId()
		return addJournal(tx, JournalEntry{ProjectID: r.ProjectID, Actor: r.RegisteredBy, Kind: "remediation", To: r.Action,
			Reason: fmt.Sprintf("remediation %d: %s on %s reported performed by %s at %d (ms). Recorded, not performed, by THESEUS. %s", r.ID, r.Action, strings.Join(r.Targets, ", "), r.PerformedBy, r.PerformedAt, r.Note)})
	})
	return r, err
}

// Remediations lists a project's reported remediation actions.
func (d *DB) Remediations(projectID string) ([]Remediation, error) {
	rows, err := d.db.Query(`SELECT id, project_id, action, targets, identities, performed_at, performed_by, note, criteria, window_sec, registered_by, registered_at FROM remediations WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Remediation{}
	for rows.Next() {
		var r Remediation
		var t, ids, cr string
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.Action, &t, &ids, &r.PerformedAt, &r.PerformedBy, &r.Note, &cr, &r.WindowSec, &r.RegisteredBy, &r.RegisteredAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(t), &r.Targets)
		_ = json.Unmarshal([]byte(ids), &r.Identities)
		_ = json.Unmarshal([]byte(cr), &r.Criteria)
		r.Targets, r.Identities = nonNil(r.Targets), nonNil(r.Identities)
		out = append(out, r)
	}
	return out, rows.Err()
}

// VerificationOutcomes is the vocabulary. It has no word for "secure".
var VerificationOutcomes = []string{"observed_improvement", "verified_remediation_criteria", "partial_remediation", "continued_suspicious_activity", "contradictory_observations", "insufficient_evidence"}

// Verification is one evaluation of a remediation's criteria.
type Verification struct {
	ID            int64           `json:"id"`
	ProjectID     string          `json:"project_id"`
	RemediationID int64           `json:"remediation_id"`
	Outcome       string          `json:"outcome"`
	Detail        json.RawMessage `json:"detail"`
	EvaluatedBy   string          `json:"evaluated_by"`
	EvaluatedAt   int64           `json:"evaluated_at"`
}

// RecordVerification appends an evaluation when its outcome or detail differs
// from the latest one for the remediation, and journals the transition. It
// reports whether anything was recorded.
func (d *DB) RecordVerification(v Verification, evidence []string) (bool, error) {
	if !contains(VerificationOutcomes, v.Outcome) {
		return false, fmt.Errorf("unknown verification outcome %q", v.Outcome)
	}
	changed := false
	err := d.withTx(func(tx *sql.Tx) error {
		var prevOutcome, prevDetail string
		err := tx.QueryRow(`SELECT outcome, detail FROM verifications WHERE remediation_id=? ORDER BY id DESC LIMIT 1`, v.RemediationID).Scan(&prevOutcome, &prevDetail)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if prevOutcome == v.Outcome && prevDetail == string(v.Detail) {
			return nil
		}
		v.EvaluatedAt = now()
		if _, err := tx.Exec(`INSERT INTO verifications(project_id, remediation_id, outcome, detail, evaluated_by, evaluated_at) VALUES(?,?,?,?,?,?)`,
			v.ProjectID, v.RemediationID, v.Outcome, string(v.Detail), v.EvaluatedBy, v.EvaluatedAt); err != nil {
			return err
		}
		changed = true
		if prevOutcome == v.Outcome {
			return nil // detail moved (more coverage), outcome did not: no transition
		}
		return addJournal(tx, JournalEntry{ProjectID: v.ProjectID, Actor: v.EvaluatedBy, Kind: "verification", From: prevOutcome, To: v.Outcome, Evidence: evidence,
			Reason: fmt.Sprintf("remediation %d evaluated against registered criteria; this is about observed telemetry, not a statement that the environment is secure", v.RemediationID)})
	})
	return changed, err
}

// Verifications lists the evaluation history, oldest first.
func (d *DB) Verifications(projectID string) ([]Verification, error) {
	rows, err := d.db.Query(`SELECT id, project_id, remediation_id, outcome, detail, evaluated_by, evaluated_at FROM verifications WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Verification{}
	for rows.Next() {
		var v Verification
		var detail string
		if err := rows.Scan(&v.ID, &v.ProjectID, &v.RemediationID, &v.Outcome, &detail, &v.EvaluatedBy, &v.EvaluatedAt); err != nil {
			return nil, err
		}
		v.Detail = json.RawMessage(detail)
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---- notes ---------------------------------------------------------------

// NoteKinds: an annotation is context; a recommendation is a suggested action
// that has not been performed.
var NoteKinds = []string{"annotation", "recommendation"}

// RecommendationCategories group recommendations in the handoff report.
var RecommendationCategories = []string{"priority", "containment", "remediation", "verification", "risk"}

// Note is a human-provided annotation or recommendation.
type Note struct {
	ID         int64  `json:"id"`
	ProjectID  string `json:"project_id"`
	Kind       string `json:"kind"`
	Category   string `json:"category,omitempty"`
	Priority   int    `json:"priority,omitempty"` // 1 = highest
	Disruptive bool   `json:"disruptive,omitempty"`
	Text       string `json:"text"`
	Author     string `json:"author"`
	CreatedAt  int64  `json:"created_at"`
}

// AddNote appends a note and journals it.
func (d *DB) AddNote(n Note) (Note, error) {
	if !contains(NoteKinds, n.Kind) {
		return n, fmt.Errorf("kind must be one of %s", strings.Join(NoteKinds, ", "))
	}
	if n.Kind == "recommendation" && !contains(RecommendationCategories, n.Category) {
		return n, fmt.Errorf("a recommendation's category must be one of %s", strings.Join(RecommendationCategories, ", "))
	}
	if strings.TrimSpace(n.Text) == "" {
		return n, errors.New("a note needs text")
	}
	err := d.withTx(func(tx *sql.Tx) error {
		if _, err := ensureIncident(tx, n.ProjectID, n.Author); err != nil {
			return err
		}
		n.CreatedAt = now()
		dis := 0
		if n.Disruptive {
			dis = 1
		}
		r, err := tx.Exec(`INSERT INTO incident_notes(project_id, kind, category, priority, disruptive, text, author, created_at) VALUES(?,?,?,?,?,?,?,?)`,
			n.ProjectID, n.Kind, n.Category, n.Priority, dis, n.Text, n.Author, n.CreatedAt)
		if err != nil {
			return err
		}
		n.ID, _ = r.LastInsertId()
		return addJournal(tx, JournalEntry{ProjectID: n.ProjectID, Actor: n.Author, Kind: n.Kind, To: n.Category, Reason: fmt.Sprintf("note %d added", n.ID)})
	})
	return n, err
}

// Notes lists a project's notes, oldest first.
func (d *DB) Notes(projectID string) ([]Note, error) {
	rows, err := d.db.Query(`SELECT id, project_id, kind, category, priority, disruptive, text, author, created_at FROM incident_notes WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Note{}
	for rows.Next() {
		var n Note
		var dis int
		if err := rows.Scan(&n.ID, &n.ProjectID, &n.Kind, &n.Category, &n.Priority, &dis, &n.Text, &n.Author, &n.CreatedAt); err != nil {
			return nil, err
		}
		n.Disruptive = dis == 1
		out = append(out, n)
	}
	return out, rows.Err()
}

// NegativeCoverage lists coverage entries whose outcome says something was
// not found, for the watch's contradiction check.
func (d *DB) NegativeCoverage(projectID string, outcomes []string) ([]Coverage, error) {
	all, err := d.CoverageList(projectID)
	if err != nil {
		return nil, err
	}
	out := []Coverage{}
	for _, c := range all {
		if contains(outcomes, c.Outcome) {
			out = append(out, c)
		}
	}
	return out, nil
}

// CountUntimed counts a host's records in the given sources that carry no
// usable timestamp.
func (d *DB) CountUntimed(projectID string, sources []string, host string) (int, error) {
	if len(sources) == 0 {
		return 0, nil
	}
	ph := make([]string, len(sources))
	args := []any{projectID, strings.ToLower(host)}
	for i, s := range sources {
		ph[i] = "?"
		args = append(args, strings.ToLower(s))
	}
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM ev_records r JOIN ev_sources s ON s.id=r.source_id WHERE r.project_id=? AND lower(r.host)=? AND r.time_ms=0 AND lower(s.name) IN (`+strings.Join(ph, ",")+`)`, args...).Scan(&n)
	return n, err
}

// Ping checks that the database answers a query.
func (d *DB) Ping() error {
	var n int
	return d.db.QueryRow(`SELECT 1`).Scan(&n)
}
