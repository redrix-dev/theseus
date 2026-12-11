package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Telemetry evidence and incidents.
//
// An evidence record is an original event as it was received (raw bytes plus
// their SHA-256) with a normalized projection beside it. The normalized
// columns are derived and may be empty; they never replace the raw record.
// Records and the incident journal are immutable at the database level: the
// triggers below refuse UPDATE and DELETE, so no code path — and no tool a
// model can reach — can rewrite original evidence or history.
const evidenceSchema = `
CREATE TABLE IF NOT EXISTS ev_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  name TEXT NOT NULL,
  format TEXT NOT NULL,
  acquisition TEXT NOT NULL,
  file_name TEXT NOT NULL DEFAULT '',
  file_sha256 TEXT NOT NULL DEFAULT '',
  file_size INTEGER NOT NULL DEFAULT 0,
  records INTEGER NOT NULL DEFAULT 0,
  duplicates INTEGER NOT NULL DEFAULT 0,
  rejected TEXT NOT NULL DEFAULT '[]',
  time_min INTEGER NOT NULL DEFAULT 0,
  time_max INTEGER NOT NULL DEFAULT 0,
  untimed INTEGER NOT NULL DEFAULT 0,
  notes TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  UNIQUE(project_id, name)
);
CREATE TABLE IF NOT EXISTS ev_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  source_id INTEGER NOT NULL,
  evidence_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  raw_ref TEXT NOT NULL,
  raw TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT '',
  event_code TEXT NOT NULL DEFAULT '',
  original_id TEXT NOT NULL DEFAULT '',
  event_time TEXT NOT NULL DEFAULT '',
  time_ms INTEGER NOT NULL DEFAULT 0,
  time_confidence TEXT NOT NULL DEFAULT 'absent',
  host TEXT NOT NULL DEFAULT '',
  user_name TEXT NOT NULL DEFAULT '',
  pid TEXT NOT NULL DEFAULT '',
  ppid TEXT NOT NULL DEFAULT '',
  image TEXT NOT NULL DEFAULT '',
  command_line TEXT NOT NULL DEFAULT '',
  parent_image TEXT NOT NULL DEFAULT '',
  parent_command_line TEXT NOT NULL DEFAULT '',
  file_path TEXT NOT NULL DEFAULT '',
  file_hash TEXT NOT NULL DEFAULT '',
  src_ip TEXT NOT NULL DEFAULT '',
  src_port TEXT NOT NULL DEFAULT '',
  dst_ip TEXT NOT NULL DEFAULT '',
  dst_port TEXT NOT NULL DEFAULT '',
  dst_host TEXT NOT NULL DEFAULT '',
  registry_key TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  ingested_at INTEGER NOT NULL,
  UNIQUE(project_id, evidence_id)
);
CREATE INDEX IF NOT EXISTS ev_records_sha ON ev_records(project_id, sha256);
CREATE INDEX IF NOT EXISTS ev_records_time ON ev_records(project_id, time_ms);
CREATE INDEX IF NOT EXISTS ev_records_host ON ev_records(project_id, host, pid);
CREATE TRIGGER IF NOT EXISTS ev_records_immutable_update BEFORE UPDATE ON ev_records
  BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END;
CREATE TRIGGER IF NOT EXISTS ev_records_immutable_delete BEFORE DELETE ON ev_records
  BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END;
CREATE TABLE IF NOT EXISTS incidents (
  project_id TEXT PRIMARY KEY,
  mode TEXT NOT NULL DEFAULT 'investigate',
  scope TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_journal (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  kind TEXT NOT NULL,
  from_state TEXT NOT NULL DEFAULT '',
  to_state TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '[]',
  reason TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_journal_ws ON incident_journal(project_id, id);
CREATE TRIGGER IF NOT EXISTS incident_journal_append_only_update BEFORE UPDATE ON incident_journal
  BEGIN SELECT RAISE(ABORT, 'the incident journal is append-only'); END;
CREATE TRIGGER IF NOT EXISTS incident_journal_append_only_delete BEFORE DELETE ON incident_journal
  BEGIN SELECT RAISE(ABORT, 'the incident journal is append-only'); END;
`

// EvSource is one acquisition: an imported file (or, later, a live source).
type EvSource struct {
	ID          int64      `json:"id"`
	ProjectID   string     `json:"project_id"`
	Name        string     `json:"name"`
	Format      string     `json:"format"`
	Acquisition string     `json:"acquisition"`
	FileName    string     `json:"file_name"`
	FileSHA256  string     `json:"file_sha256"`
	FileSize    int64      `json:"file_size"`
	Records     int        `json:"records"`
	Duplicates  int        `json:"duplicates"`
	Rejected    []Rejected `json:"rejected"`
	TimeMin     int64      `json:"time_min"` // 0 when no record carried a usable time
	TimeMax     int64      `json:"time_max"`
	Untimed     int        `json:"untimed"` // records with no usable timestamp
	Notes       string     `json:"notes"`   // operator-stated visibility and retention limits
	CreatedAt   int64      `json:"created_at"`
}

// Rejected is an input item that could not become a record, and why. It is
// kept on the source so an import never silently loses data.
type Rejected struct {
	Ref    string `json:"ref"`
	Reason string `json:"reason"`
}

// EvRecord is one original event and its normalized projection.
type EvRecord struct {
	ID                int64  `json:"-"`
	ProjectID         string `json:"-"`
	SourceID          int64  `json:"source_id"`
	Source            string `json:"source"` // source name, filled on read
	EvidenceID        string `json:"evidence_id"`
	Seq               int64  `json:"seq"`
	RawRef            string `json:"raw_ref"` // "line 12", "row 5", "event 3"
	Raw               string `json:"raw"`
	SHA256            string `json:"sha256"`
	Provider          string `json:"provider,omitempty"`
	EventCode         string `json:"event_code,omitempty"`
	OriginalID        string `json:"original_id,omitempty"`
	EventTime         string `json:"event_time,omitempty"`
	TimeMS            int64  `json:"time_ms,omitempty"`
	TimeConfidence    string `json:"time_confidence"`
	Host              string `json:"host,omitempty"`
	User              string `json:"user,omitempty"`
	PID               string `json:"pid,omitempty"`
	PPID              string `json:"ppid,omitempty"`
	Image             string `json:"image,omitempty"`
	CommandLine       string `json:"command_line,omitempty"`
	ParentImage       string `json:"parent_image,omitempty"`
	ParentCommandLine string `json:"parent_command_line,omitempty"`
	FilePath          string `json:"file_path,omitempty"`
	FileHash          string `json:"file_hash,omitempty"`
	SrcIP             string `json:"src_ip,omitempty"`
	SrcPort           string `json:"src_port,omitempty"`
	DstIP             string `json:"dst_ip,omitempty"`
	DstPort           string `json:"dst_port,omitempty"`
	DstHost           string `json:"dst_host,omitempty"`
	RegistryKey       string `json:"registry_key,omitempty"`
	Category          string `json:"category,omitempty"`
	IngestedAt        int64  `json:"ingested_at"`
}

const evColumns = `r.id, r.project_id, r.source_id, s.name, r.evidence_id, r.seq, r.raw_ref, r.raw, r.sha256, r.provider, r.event_code, r.original_id,
r.event_time, r.time_ms, r.time_confidence, r.host, r.user_name, r.pid, r.ppid, r.image, r.command_line, r.parent_image, r.parent_command_line,
r.file_path, r.file_hash, r.src_ip, r.src_port, r.dst_ip, r.dst_port, r.dst_host, r.registry_key, r.category, r.ingested_at`

func scanRecord(sc interface{ Scan(...any) error }) (EvRecord, error) {
	var r EvRecord
	err := sc.Scan(&r.ID, &r.ProjectID, &r.SourceID, &r.Source, &r.EvidenceID, &r.Seq, &r.RawRef, &r.Raw, &r.SHA256, &r.Provider, &r.EventCode, &r.OriginalID,
		&r.EventTime, &r.TimeMS, &r.TimeConfidence, &r.Host, &r.User, &r.PID, &r.PPID, &r.Image, &r.CommandLine, &r.ParentImage, &r.ParentCommandLine,
		&r.FilePath, &r.FileHash, &r.SrcIP, &r.SrcPort, &r.DstIP, &r.DstPort, &r.DstHost, &r.RegistryKey, &r.Category, &r.IngestedAt)
	return r, err
}

// Incident is the operational state of a SecDef project. One per project.
type Incident struct {
	ProjectID string `json:"project_id"`
	Mode      string `json:"mode"`
	Scope     Scope  `json:"scope"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

// Scope is what the incident authorizes agents to look at. It is written only
// by the operator (through the API) and read by the tool broker on every call.
type Scope struct {
	// Hosts in scope. Empty means no host restriction inside granted sources.
	Hosts []string `json:"hosts"`
	// Identities of interest (informational; not a query restriction).
	Identities []string `json:"identities"`
	// TimeFrom / TimeTo bound queries, RFC 3339. Empty means unbounded.
	TimeFrom string `json:"time_from,omitempty"`
	TimeTo   string `json:"time_to,omitempty"`
	// Sources granted to this incident by name. Empty means none: a source
	// that is not granted cannot be queried.
	Sources []string `json:"sources"`
}

// JournalEntry is one material state transition.
type JournalEntry struct {
	ID        int64    `json:"id"`
	ProjectID string   `json:"project_id"`
	Actor     string   `json:"actor"` // "operator", "broker", "importer", agent label
	Kind      string   `json:"kind"`  // mode, scope, import, policy_refusal, …
	From      string   `json:"from"`
	To        string   `json:"to"`
	Evidence  []string `json:"evidence"`
	Reason    string   `json:"reason"`
	CreatedAt int64    `json:"created_at"`
}

// ErrNoIncident means the project has no incident record yet.
var ErrNoIncident = errors.New("no incident record for this project")

// IncidentModes are the operational modes, in lifecycle order.
var IncidentModes = []string{"investigate", "watch", "handoff", "verify"}

func normalizeScope(s Scope) Scope {
	clean := func(xs []string) []string {
		out := []string{}
		seen := map[string]bool{}
		for _, x := range xs {
			x = strings.TrimSpace(x)
			k := strings.ToLower(x)
			if x == "" || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, x)
		}
		return out
	}
	s.Hosts, s.Identities, s.Sources = clean(s.Hosts), clean(s.Identities), clean(s.Sources)
	s.TimeFrom, s.TimeTo = strings.TrimSpace(s.TimeFrom), strings.TrimSpace(s.TimeTo)
	return s
}

func scopeJSON(s Scope) string {
	b, _ := json.Marshal(normalizeScope(s))
	return string(b)
}

// Incident reads a project's incident.
func (d *DB) Incident(projectID string) (Incident, error) {
	var in Incident
	var scope string
	err := d.db.QueryRow(`SELECT project_id, mode, scope, created_at, updated_at FROM incidents WHERE project_id=?`, projectID).
		Scan(&in.ProjectID, &in.Mode, &scope, &in.CreatedAt, &in.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Incident{}, ErrNoIncident
	}
	if err != nil {
		return Incident{}, err
	}
	_ = json.Unmarshal([]byte(scope), &in.Scope)
	in.Scope = normalizeScope(in.Scope)
	return in, nil
}

func addJournal(tx *sql.Tx, e JournalEntry) error {
	if e.Evidence == nil {
		e.Evidence = []string{}
	}
	ev, _ := json.Marshal(e.Evidence)
	_, err := tx.Exec(`INSERT INTO incident_journal(project_id, actor, kind, from_state, to_state, evidence, reason, created_at) VALUES(?,?,?,?,?,?,?,?)`,
		e.ProjectID, e.Actor, e.Kind, e.From, e.To, string(ev), e.Reason, now())
	return err
}

// ensureIncident creates the incident row inside tx when it is missing, and
// journals the creation. It returns the current incident.
func ensureIncident(tx *sql.Tx, projectID, actor string) (Incident, error) {
	var in Incident
	var scope string
	err := tx.QueryRow(`SELECT project_id, mode, scope, created_at, updated_at FROM incidents WHERE project_id=?`, projectID).
		Scan(&in.ProjectID, &in.Mode, &scope, &in.CreatedAt, &in.UpdatedAt)
	if err == nil {
		_ = json.Unmarshal([]byte(scope), &in.Scope)
		in.Scope = normalizeScope(in.Scope)
		return in, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Incident{}, err
	}
	t := now()
	in = Incident{ProjectID: projectID, Mode: "investigate", Scope: normalizeScope(Scope{}), CreatedAt: t, UpdatedAt: t}
	if _, err := tx.Exec(`INSERT INTO incidents(project_id, mode, scope, created_at, updated_at) VALUES(?,?,?,?,?)`, projectID, in.Mode, scopeJSON(in.Scope), t, t); err != nil {
		return Incident{}, err
	}
	return in, addJournal(tx, JournalEntry{ProjectID: projectID, Actor: actor, Kind: "incident", To: "investigate", Reason: "incident opened"})
}

// withTx runs fn in a transaction. The pool has one connection, so fn must
// use tx for every statement.
func (d *DB) withTx(fn func(*sql.Tx) error) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// OpenIncident creates the project's incident if it does not exist.
func (d *DB) OpenIncident(projectID, actor string) (Incident, error) {
	var in Incident
	err := d.withTx(func(tx *sql.Tx) error {
		var err error
		in, err = ensureIncident(tx, projectID, actor)
		return err
	})
	return in, err
}

// SetIncidentMode moves the incident to a mode and journals the transition in
// the same transaction. A reason is required: a transition without one cannot
// be reconstructed later.
func (d *DB) SetIncidentMode(projectID, mode, actor, reason string, evidence []string) (Incident, error) {
	if !contains(IncidentModes, mode) {
		return Incident{}, fmt.Errorf("mode must be one of %s", strings.Join(IncidentModes, ", "))
	}
	if strings.TrimSpace(reason) == "" {
		return Incident{}, errors.New("a mode change needs a reason")
	}
	var out Incident
	err := d.withTx(func(tx *sql.Tx) error {
		in, err := ensureIncident(tx, projectID, actor)
		if err != nil {
			return err
		}
		if in.Mode == mode {
			return fmt.Errorf("the incident is already in %s", mode)
		}
		if _, err := tx.Exec(`UPDATE incidents SET mode=?, updated_at=? WHERE project_id=?`, mode, now(), projectID); err != nil {
			return err
		}
		if err := addJournal(tx, JournalEntry{ProjectID: projectID, Actor: actor, Kind: "mode", From: in.Mode, To: mode, Evidence: evidence, Reason: reason}); err != nil {
			return err
		}
		in.Mode = mode
		out = in
		return nil
	})
	return out, err
}

// SetIncidentScope replaces the scope and journals before and after.
func (d *DB) SetIncidentScope(projectID string, s Scope, actor, reason string) (Incident, error) {
	if strings.TrimSpace(reason) == "" {
		return Incident{}, errors.New("a scope change needs a reason")
	}
	var out Incident
	err := d.withTx(func(tx *sql.Tx) error {
		in, err := ensureIncident(tx, projectID, actor)
		if err != nil {
			return err
		}
		next := scopeJSON(s)
		prev := scopeJSON(in.Scope)
		if next == prev {
			return errors.New("the scope is unchanged")
		}
		if _, err := tx.Exec(`UPDATE incidents SET scope=?, updated_at=? WHERE project_id=?`, next, now(), projectID); err != nil {
			return err
		}
		if err := addJournal(tx, JournalEntry{ProjectID: projectID, Actor: actor, Kind: "scope", From: prev, To: next, Reason: reason}); err != nil {
			return err
		}
		in.Scope = normalizeScope(s)
		out = in
		return nil
	})
	return out, err
}

// AppendJournal records an event that is not a state transition of the
// incident row (a policy refusal, an export).
func (d *DB) AppendJournal(e JournalEntry) error {
	return d.withTx(func(tx *sql.Tx) error { return addJournal(tx, e) })
}

// Journal lists the incident journal oldest first.
func (d *DB) Journal(projectID string) ([]JournalEntry, error) {
	rows, err := d.db.Query(`SELECT id, project_id, actor, kind, from_state, to_state, evidence, reason, created_at FROM incident_journal WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JournalEntry{}
	for rows.Next() {
		var e JournalEntry
		var ev string
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.Actor, &e.Kind, &e.From, &e.To, &ev, &e.Reason, &e.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ev), &e.Evidence)
		if e.Evidence == nil {
			e.Evidence = []string{}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ImportResult is what an import committed.
type ImportResult struct {
	Source     EvSource `json:"source"`
	Duplicates []string `json:"duplicates"` // "ref → existing evidence id"
	Granted    bool     `json:"granted"`
}

// ImportEvidence commits one acquisition atomically: the source row, every
// new record, the incident's source grant (when grant is set) and the journal
// entries. Either all of it lands or none of it does. A record whose raw
// SHA-256 the project already holds is not stored again; it is reported as a
// duplicate naming the existing evidence id.
func (d *DB) ImportEvidence(src EvSource, recs []EvRecord, grant bool, actor string) (ImportResult, error) {
	res := ImportResult{Duplicates: []string{}}
	err := d.withTx(func(tx *sql.Tx) error {
		if src.Rejected == nil {
			src.Rejected = []Rejected{}
		}
		rej, _ := json.Marshal(src.Rejected)
		src.CreatedAt = now()
		r, err := tx.Exec(`INSERT INTO ev_sources(project_id, name, format, acquisition, file_name, file_sha256, file_size, rejected, notes, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			src.ProjectID, src.Name, src.Format, src.Acquisition, src.FileName, src.FileSHA256, src.FileSize, string(rej), src.Notes, src.CreatedAt)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return fmt.Errorf("a source named %q already exists in this project; choose another name", src.Name)
			}
			return err
		}
		src.ID, _ = r.LastInsertId()
		seq := int64(0)
		ingested := now()
		for _, rec := range recs {
			var existing string
			err := tx.QueryRow(`SELECT evidence_id FROM ev_records WHERE project_id=? AND sha256=? LIMIT 1`, src.ProjectID, rec.SHA256).Scan(&existing)
			if err == nil {
				src.Duplicates++
				res.Duplicates = append(res.Duplicates, rec.RawRef+" → "+existing)
				continue
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			seq++
			rec.ProjectID, rec.SourceID, rec.Seq, rec.IngestedAt = src.ProjectID, src.ID, seq, ingested
			rec.EvidenceID = fmt.Sprintf("ev:%s:%d", src.Name, seq)
			if rec.TimeConfidence == "" {
				rec.TimeConfidence = "absent"
			}
			if _, err := tx.Exec(`INSERT INTO ev_records(project_id, source_id, evidence_id, seq, raw_ref, raw, sha256, provider, event_code, original_id,
				event_time, time_ms, time_confidence, host, user_name, pid, ppid, image, command_line, parent_image, parent_command_line,
				file_path, file_hash, src_ip, src_port, dst_ip, dst_port, dst_host, registry_key, category, ingested_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				rec.ProjectID, rec.SourceID, rec.EvidenceID, rec.Seq, rec.RawRef, rec.Raw, rec.SHA256, rec.Provider, rec.EventCode, rec.OriginalID,
				rec.EventTime, rec.TimeMS, rec.TimeConfidence, rec.Host, rec.User, rec.PID, rec.PPID, rec.Image, rec.CommandLine, rec.ParentImage, rec.ParentCommandLine,
				rec.FilePath, rec.FileHash, rec.SrcIP, rec.SrcPort, rec.DstIP, rec.DstPort, rec.DstHost, rec.RegistryKey, rec.Category, rec.IngestedAt); err != nil {
				return err
			}
			src.Records++
			if rec.TimeMS == 0 {
				src.Untimed++
				continue
			}
			if src.TimeMin == 0 || rec.TimeMS < src.TimeMin {
				src.TimeMin = rec.TimeMS
			}
			if rec.TimeMS > src.TimeMax {
				src.TimeMax = rec.TimeMS
			}
		}
		if _, err := tx.Exec(`UPDATE ev_sources SET records=?, duplicates=?, time_min=?, time_max=?, untimed=? WHERE id=?`,
			src.Records, src.Duplicates, src.TimeMin, src.TimeMax, src.Untimed, src.ID); err != nil {
			return err
		}
		in, err := ensureIncident(tx, src.ProjectID, actor)
		if err != nil {
			return err
		}
		reason := fmt.Sprintf("imported %s (%s, sha256 %s): %d records, %d duplicates, %d rejected", src.FileName, src.Format, src.FileSHA256, src.Records, src.Duplicates, len(src.Rejected))
		if err := addJournal(tx, JournalEntry{ProjectID: src.ProjectID, Actor: actor, Kind: "import", To: src.Name, Reason: reason}); err != nil {
			return err
		}
		if grant && !containsFold(in.Scope.Sources, src.Name) {
			prev := scopeJSON(in.Scope)
			in.Scope.Sources = append(in.Scope.Sources, src.Name)
			next := scopeJSON(in.Scope)
			if _, err := tx.Exec(`UPDATE incidents SET scope=?, updated_at=? WHERE project_id=?`, next, now(), src.ProjectID); err != nil {
				return err
			}
			if err := addJournal(tx, JournalEntry{ProjectID: src.ProjectID, Actor: actor, Kind: "scope", From: prev, To: next, Reason: "source " + src.Name + " granted at import"}); err != nil {
				return err
			}
			res.Granted = true
		}
		res.Source = src
		return nil
	})
	return res, err
}

// RecordSHA256 is the digest an evidence record is stored under: SHA-256 of
// its raw bytes, lowercase hex.
func RecordSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// RecordIntact recomputes a record's digest and compares it with the stored
// one. The triggers make a mismatch impossible through SQL UPDATE; this is
// the check for everything else (a database edited outside the harness).
func RecordIntact(r EvRecord) bool {
	return r.SHA256 != "" && RecordSHA256([]byte(r.Raw)) == r.SHA256
}

func containsFold(xs []string, s string) bool {
	for _, x := range xs {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// EvSources lists a project's sources in import order.
func (d *DB) EvSources(projectID string) ([]EvSource, error) {
	rows, err := d.db.Query(`SELECT id, project_id, name, format, acquisition, file_name, file_sha256, file_size, records, duplicates, rejected, time_min, time_max, untimed, notes, created_at
		FROM ev_sources WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EvSource{}
	for rows.Next() {
		var s EvSource
		var rej string
		if err := rows.Scan(&s.ID, &s.ProjectID, &s.Name, &s.Format, &s.Acquisition, &s.FileName, &s.FileSHA256, &s.FileSize, &s.Records, &s.Duplicates, &rej, &s.TimeMin, &s.TimeMax, &s.Untimed, &s.Notes, &s.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(rej), &s.Rejected)
		if s.Rejected == nil {
			s.Rejected = []Rejected{}
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// EvRecord reads one record by evidence id.
func (d *DB) EvRecord(projectID, evidenceID string) (EvRecord, error) {
	row := d.db.QueryRow(`SELECT `+evColumns+` FROM ev_records r JOIN ev_sources s ON s.id=r.source_id WHERE r.project_id=? AND r.evidence_id=?`, projectID, evidenceID)
	r, err := scanRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return EvRecord{}, fmt.Errorf("no evidence record %q in this project", evidenceID)
	}
	return r, err
}

// EvFilter is a structured query. Every field is optional; the zero value
// matches everything the caller's source and host restrictions allow. The
// broker builds it from validated tool input; nothing here is free text that
// reaches SQL other than as a bound parameter.
type EvFilter struct {
	Sources      []string // source names; required non-empty (an empty list matches nothing)
	Hosts        []string // when non-empty, records must be on one of these hosts (case-insensitive)
	Host         string
	User         string
	PID          string
	PPID         string
	Category     string
	EventCode    string
	ImageLike    string // substring, case-insensitive
	CommandLike  string
	FileLike     string
	RegistryLike string
	DstIP        string
	DstPort      string
	FromMS       int64 // inclusive; 0 = unbounded
	ToMS         int64 // inclusive; 0 = unbounded
	TimedOnly    bool  // records without a usable time are excluded
	Offset       int   // pagination: skip this many matches
	Limit        int
	OrderByTime  bool
	Desc         bool // newest first (with OrderByTime)
}

func likeEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(strings.ToLower(s)) + "%"
}

// EvQuery runs a structured query. It returns the matching page and whether
// more records matched than were returned.
func (d *DB) EvQuery(projectID string, f EvFilter) ([]EvRecord, bool, error) {
	if len(f.Sources) == 0 {
		return []EvRecord{}, false, nil
	}
	where := []string{"r.project_id=?"}
	args := []any{projectID}
	in := func(col string, vals []string) {
		ph := make([]string, len(vals))
		for i, v := range vals {
			ph[i] = "?"
			args = append(args, strings.ToLower(v))
		}
		where = append(where, "lower("+col+") IN ("+strings.Join(ph, ",")+")")
	}
	in("s.name", f.Sources)
	if len(f.Hosts) > 0 {
		in("r.host", f.Hosts)
	}
	eq := func(col, v string) {
		if v != "" {
			where = append(where, "lower("+col+")=?")
			args = append(args, strings.ToLower(v))
		}
	}
	eq("r.host", f.Host)
	eq("r.user_name", f.User)
	eq("r.pid", f.PID)
	eq("r.ppid", f.PPID)
	eq("r.category", f.Category)
	eq("r.event_code", f.EventCode)
	eq("r.dst_ip", f.DstIP)
	eq("r.dst_port", f.DstPort)
	like := func(col, v string) {
		if v != "" {
			where = append(where, "lower("+col+") LIKE ? ESCAPE '\\'")
			args = append(args, likeEscape(v))
		}
	}
	like("r.image", f.ImageLike)
	like("r.command_line", f.CommandLike)
	like("r.file_path", f.FileLike)
	like("r.registry_key", f.RegistryLike)
	if f.FromMS > 0 || f.ToMS > 0 || f.TimedOnly {
		where = append(where, "r.time_ms > 0")
	}
	if f.FromMS > 0 {
		where = append(where, "r.time_ms >= ?")
		args = append(args, f.FromMS)
	}
	if f.ToMS > 0 {
		where = append(where, "r.time_ms <= ?")
		args = append(args, f.ToMS)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 20
	}
	order := "r.id"
	if f.OrderByTime {
		order = "r.time_ms, r.id"
		if f.Desc {
			order = "r.time_ms DESC, r.id DESC"
		}
	}
	q := `SELECT ` + evColumns + ` FROM ev_records r JOIN ev_sources s ON s.id=r.source_id WHERE ` + strings.Join(where, " AND ") + ` ORDER BY ` + order + ` LIMIT ? OFFSET ?`
	args = append(args, limit+1, max(f.Offset, 0))
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []EvRecord{}
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, r)
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, rows.Err()
}

// HostCounts counts records per host per source, for coverage gaps.
func (d *DB) HostCounts(projectID string, sources []string) (map[string]map[string]int, error) {
	out := map[string]map[string]int{}
	if len(sources) == 0 {
		return out, nil
	}
	ph := make([]string, len(sources))
	args := []any{projectID}
	for i, s := range sources {
		ph[i] = "?"
		args = append(args, strings.ToLower(s))
	}
	rows, err := d.db.Query(`SELECT lower(r.host), s.name, COUNT(*) FROM ev_records r JOIN ev_sources s ON s.id=r.source_id
		WHERE r.project_id=? AND lower(s.name) IN (`+strings.Join(ph, ",")+`) GROUP BY lower(r.host), s.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var host, src string
		var n int
		if err := rows.Scan(&host, &src, &n); err != nil {
			return nil, err
		}
		if out[host] == nil {
			out[host] = map[string]int{}
		}
		out[host][src] = n
	}
	return out, rows.Err()
}
