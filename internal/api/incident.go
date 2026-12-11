package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/incident"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/store"
	"github.com/redrix-dev/theseus/internal/telemetry"
)

// Incident endpoints. Every write here is an operator act and is journaled by
// the store in the same transaction as the change. Agents have no route to
// any of it: scope, grants and mode are written only here.

func (s *Server) incidentRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/projects/{id}/incident", s.getIncident)
	m.HandleFunc("PUT /api/projects/{id}/incident/scope", s.putIncidentScope)
	m.HandleFunc("PUT /api/projects/{id}/incident/mode", s.putIncidentMode)
	m.HandleFunc("GET /api/projects/{id}/incident/report", s.incidentReport)
	m.HandleFunc("POST /api/projects/{id}/evidence", s.importEvidence)
	m.HandleFunc("POST /api/projects/{id}/evidence/demo", s.importDemo)
	m.HandleFunc("GET /api/projects/{id}/evidence", s.listEvidence)
	m.HandleFunc("GET /api/projects/{id}/evidence/{eid}", s.evidenceRecord)
	s.lifecycleRoutes(m)
}

// telemetryProject resolves a project whose pack uses the telemetry tools.
// Other packs have no incident: refusing here keeps a reverse-engineering
// project from growing an incident record by accident.
func (s *Server) telemetryProject(w http.ResponseWriter, r *http.Request) (config.Project, *pack.Pack, bool) {
	ws, ok := s.project(w, r)
	if !ok {
		return ws, nil, false
	}
	p, err := s.E.Packs.Resolve(ws.Pack, pack.LaneStatic)
	if err != nil {
		fail(w, 400, err)
		return ws, nil, false
	}
	if usesTelemetry(p) {
		return ws, p, true
	}
	fail(w, 400, fmt.Errorf("pack %q does not use telemetry evidence; incidents belong to telemetry packs", p.ID))
	return ws, nil, false
}

// usesTelemetry reports whether a pack's agents query telemetry evidence,
// which is what gives its projects an incident.
func usesTelemetry(p *pack.Pack) bool {
	for _, n := range p.Tools.Catalog {
		if n == "ev_query" {
			return true
		}
	}
	return false
}

func (s *Server) getIncident(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	in, err := s.E.DB.Incident(ws.ID)
	if errors.Is(err, store.ErrNoIncident) {
		in, err = s.E.DB.OpenIncident(ws.ID, "operator")
	}
	if err != nil {
		fail(w, 500, err)
		return
	}
	journal, err := s.E.DB.Journal(ws.ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	sources, err := s.E.DB.EvSources(ws.ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	formats := []telemetry.Descriptor{}
	for _, id := range telemetry.FormatIDs {
		formats = append(formats, telemetry.Importers[id].Descriptor())
	}
	life, err := s.lifecycleState(ws.ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	names := []string{}
	for _, src := range sources {
		names = append(names, src.Name)
	}
	hosts, err := s.E.DB.HostCounts(ws.ID, names)
	if err != nil {
		fail(w, 500, err)
		return
	}
	out := map[string]any{"host_counts": hosts,
		"incident": in, "journal": journal, "sources": sources, "formats": formats,
		"tools": telemetry.Decls, "scenarios": telemetry.ScenarioNames(),
		"implemented_modes": implementedModes,
		"line_formats":      telemetry.LineFormatIDs(), "inbox_configured": s.E.Inbox != "",
		"conditions": telemetry.WatchConditions, "remediation_actions": store.RemediationActions,
		"verification_outcomes": store.VerificationOutcomes, "verify_statement": telemetry.VerifyStatement,
	}
	for k, v := range life {
		out[k] = v
	}
	writeJSON(w, out)
}

// implementedModes is reported to clients. Every lifecycle mode is built
// (Phase C), so SetIncidentMode's vocabulary check is the only gate; the
// 409 refusal of unbuilt modes was removed with the last unbuilt mode (D12).
var implementedModes = store.IncidentModes

func (s *Server) putIncidentScope(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	var in struct {
		Scope  store.Scope `json:"scope"`
		Reason string      `json:"reason"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	if err := validScope(s.E.DB, ws.ID, in.Scope); err != nil {
		fail(w, 400, err)
		return
	}
	got, err := s.E.DB.SetIncidentScope(ws.ID, in.Scope, "operator", in.Reason)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, got)
}

func validScope(db *store.DB, projectID string, sc store.Scope) error {
	for _, t := range []string{sc.TimeFrom, sc.TimeTo} {
		if t == "" {
			continue
		}
		if _, err := parseRFC3339(t); err != nil {
			return fmt.Errorf("scope times must be RFC 3339, got %q", t)
		}
	}
	sources, err := db.EvSources(projectID)
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, src := range sources {
		known[strings.ToLower(src.Name)] = true
	}
	for _, g := range sc.Sources {
		if !known[strings.ToLower(strings.TrimSpace(g))] {
			return fmt.Errorf("source %q does not exist in this project", g)
		}
	}
	return nil
}

func parseRFC3339(s string) (time.Time, error) { return time.Parse(time.RFC3339, s) }

func (s *Server) putIncidentMode(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	var in struct {
		Mode   string `json:"mode"`
		Reason string `json:"reason"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	got, err := s.E.DB.SetIncidentMode(ws.ID, in.Mode, "operator", in.Reason, nil)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, got)
}

func (s *Server) importEvidence(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, telemetry.MaxImportBytes+1))
	if err != nil {
		fail(w, 413, fmt.Errorf("the upload is over the %d-byte limit", telemetry.MaxImportBytes))
		return
	}
	res, err := telemetry.Import(s.E.DB, telemetry.ImportRequest{
		ProjectID: ws.ID, Name: q.Get("name"), Format: q.Get("format"), FileName: q.Get("file_name"),
		Notes: q.Get("notes"), Data: data, Grant: q.Get("grant") != "0", Actor: "operator",
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, res)
}

func (s *Server) importDemo(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	var in struct {
		Scenario string `json:"scenario"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	res, err := telemetry.LoadScenario(s.E.DB, ws.ID, in.Scenario)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, res)
}

// maxEvidencePage bounds one page of the operator's record browser.
const maxEvidencePage = 200

// listEvidence is the operator's record browser. It reads every source the
// project holds, granted or not: scope restricts what agents may query, and
// the operator is the one who decides scope. It is a read and writes nothing,
// not even the journal.
func (s *Server) listEvidence(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := store.EvFilter{Host: q.Get("host"), User: q.Get("user"), Category: q.Get("category"), EventCode: q.Get("event_code"),
		ImageLike: q.Get("image"), CommandLike: q.Get("command"), FileLike: q.Get("file"), RegistryLike: q.Get("registry"),
		DstIP: q.Get("dst_ip"), DstPort: q.Get("dst_port"), OrderByTime: q.Get("order") == "time", Desc: q.Get("desc") == "1"}
	for _, v := range q["source"] {
		for _, n := range strings.Split(v, ",") {
			if n = strings.TrimSpace(n); n != "" {
				f.Sources = append(f.Sources, n)
			}
		}
	}
	if len(f.Sources) == 0 {
		sources, err := s.E.DB.EvSources(ws.ID)
		if err != nil {
			fail(w, 500, err)
			return
		}
		for _, src := range sources {
			f.Sources = append(f.Sources, src.Name)
		}
	}
	var probs []string
	for k, dst := range map[string]*int64{"from": &f.FromMS, "to": &f.ToMS} {
		if v := q.Get(k); v != "" {
			t, err := parseRFC3339(v)
			if err != nil {
				probs = append(probs, fmt.Sprintf("%s must be RFC 3339, got %q", k, v))
				continue
			}
			*dst = t.UnixMilli()
		}
	}
	for k, dst := range map[string]*int{"offset": &f.Offset, "limit": &f.Limit} {
		if v := q.Get(k); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				probs = append(probs, fmt.Sprintf("%s must be a non-negative integer", k))
				continue
			}
			*dst = n
		}
	}
	if len(probs) > 0 {
		sort.Strings(probs)
		fail(w, 400, errors.New(strings.Join(probs, "; ")))
		return
	}
	if f.Limit == 0 {
		f.Limit = 50
	}
	f.Limit = min(f.Limit, maxEvidencePage)
	recs, more, err := s.E.DB.EvQuery(ws.ID, f)
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, map[string]any{"records": recs, "more": more, "offset": f.Offset, "limit": f.Limit})
}

func (s *Server) evidenceRecord(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	rec, err := s.E.DB.EvRecord(ws.ID, r.PathValue("eid"))
	if err != nil {
		fail(w, 404, err)
		return
	}
	writeJSON(w, map[string]any{"record": rec, "intact": store.RecordIntact(rec)})
}

func (s *Server) incidentReport(w http.ResponseWriter, r *http.Request) {
	ws, p, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	rep, err := incident.Build(s.E.DB, p, ws.ID, ws.Name)
	if err != nil {
		fail(w, 400, err)
		return
	}
	_ = s.E.DB.AppendJournal(store.JournalEntry{ProjectID: ws.ID, Actor: "operator", Kind: "export", To: r.URL.Query().Get("format"), Reason: "incident report exported"})
	if r.URL.Query().Get("format") == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte(rep.Markdown()))
		return
	}
	b, err := rep.JSON()
	if err != nil {
		fail(w, 500, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(b)
}
