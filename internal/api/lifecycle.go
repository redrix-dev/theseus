package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/redrix-dev/theseus/internal/store"
	"github.com/redrix-dev/theseus/internal/telemetry"
)

// WATCH, VERIFY and HANDOFF endpoints. Every definition here is an operator
// act: agents have no tool that creates a collector, a watch, a remediation
// or a note, so nothing found in evidence can create one.

func (s *Server) lifecycleRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/projects/{id}/incident/collectors", s.createCollector)
	m.HandleFunc("PUT /api/projects/{id}/incident/collectors/{cid}", s.setCollectorStatus)
	m.HandleFunc("POST /api/projects/{id}/incident/watches", s.createWatch)
	m.HandleFunc("PUT /api/projects/{id}/incident/watches/{wid}", s.setWatchStatus)
	m.HandleFunc("POST /api/projects/{id}/incident/watches/{wid}/run", s.runWatch)
	m.HandleFunc("GET /api/projects/{id}/incident/watches/{wid}/hits", s.watchHits)
	m.HandleFunc("POST /api/projects/{id}/incident/tick", s.tickIncident)
	m.HandleFunc("POST /api/projects/{id}/incident/remediations", s.registerRemediation)
	m.HandleFunc("POST /api/projects/{id}/incident/remediations/{rid}/evaluate", s.evaluateRemediation)
	m.HandleFunc("POST /api/projects/{id}/incident/notes", s.addNote)
}

type collectorView struct {
	store.Collector
	Healthy bool                 `json:"healthy"`
	Health  string               `json:"health"`
	Adapter telemetry.Descriptor `json:"adapter"`
}

type remediationView struct {
	store.Remediation
	Latest  *store.Verification  `json:"latest_verification"`
	History []store.Verification `json:"history"`
}

func (s *Server) lifecycleState(projectID string) (map[string]any, error) {
	cols, err := s.E.DB.Collectors(projectID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	cv := []collectorView{}
	for _, c := range cols {
		ok, detail := telemetry.SourceHealth(s.E.DB, projectID, c.Source, 0, now)
		cv = append(cv, collectorView{Collector: c, Healthy: ok, Health: detail, Adapter: telemetry.CollectorDescriptor(c.Format)})
	}
	watches, err := s.E.DB.Watches(projectID)
	if err != nil {
		return nil, err
	}
	esc, err := s.E.DB.Escalations(projectID)
	if err != nil {
		return nil, err
	}
	rems, err := s.E.DB.Remediations(projectID)
	if err != nil {
		return nil, err
	}
	vers, err := s.E.DB.Verifications(projectID)
	if err != nil {
		return nil, err
	}
	rv := []remediationView{}
	for _, r := range rems {
		v := remediationView{Remediation: r, History: []store.Verification{}}
		for i := range vers {
			if vers[i].RemediationID == r.ID {
				v.History = append(v.History, vers[i])
				v.Latest = &vers[i]
			}
		}
		rv = append(rv, v)
	}
	notes, err := s.E.DB.Notes(projectID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"collectors": cv, "watches": watches, "escalations": esc, "remediations": rv, "notes": notes}, nil
}

func pathID(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", name)
	}
	return id, nil
}

func (s *Server) createCollector(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	var in struct {
		Source string `json:"source"`
		Format string `json:"format"`
		Path   string `json:"path"`
		Notes  string `json:"notes"`
		Grant  bool   `json:"grant"`
		Reason string `json:"reason"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	if !telemetry.ValidSourceName(in.Source) {
		fail(w, 400, fmt.Errorf("source name %q must be 1-40 of a-z 0-9 _ - (it becomes part of every evidence id)", in.Source))
		return
	}
	if _, ok := telemetry.LineFormats[in.Format]; !ok {
		fail(w, 400, fmt.Errorf("format %q cannot be tailed; line formats: %s", in.Format, strings.Join(telemetry.LineFormatIDs(), ", ")))
		return
	}
	if _, err := telemetry.InboxPath(s.E.Inbox, in.Path); err != nil {
		fail(w, 400, err)
		return
	}
	c, err := s.E.DB.CreateCollector(store.Collector{ProjectID: ws.ID, Source: in.Source, Format: in.Format, Path: in.Path}, in.Notes, in.Grant, "operator", in.Reason)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, c)
}

func (s *Server) setCollectorStatus(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	id, err := pathID(r, "cid")
	if err != nil {
		fail(w, 400, err)
		return
	}
	var in struct{ Status, Reason string }
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	c, err := s.E.DB.SetCollectorStatus(ws.ID, id, in.Status, "operator", in.Reason)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, c)
}

// watchInput is a watch definition as the operator submits it.
type watchInput struct {
	Name            string            `json:"name"`
	Indicators      []store.Indicator `json:"indicators"`
	CriticalSources []string          `json:"critical_sources"`
	MaxSilenceSec   int64             `json:"max_silence_sec"`
	IntervalSec     int64             `json:"interval_sec"`
	ExpiresAt       string            `json:"expires_at"` // RFC 3339; empty = never
	MaxWakes        int               `json:"max_wakes"`
	AutoWake        bool              `json:"auto_wake"`
	FromStart       bool              `json:"from_start"`
	Reason          string            `json:"reason"`
}

// Watch budgets the operator cannot exceed.
const (
	maxIndicators    = 20
	minIntervalSec   = 10
	maxWakesPerWatch = 20
)

func (s *Server) createWatch(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	var in watchInput
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	var probs []string
	if !telemetry.ValidSourceName(in.Name) {
		probs = append(probs, "name must be 1-40 of a-z 0-9 _ -")
	}
	if len(in.Indicators) == 0 && len(in.CriticalSources) == 0 {
		probs = append(probs, "a watch needs at least one indicator or critical source")
	}
	if len(in.Indicators) > maxIndicators {
		probs = append(probs, fmt.Sprintf("at most %d indicators", maxIndicators))
	}
	seen := map[string]bool{}
	for _, ind := range in.Indicators {
		if err := telemetry.ValidateIndicator(ind); err != nil {
			probs = append(probs, err.Error())
		}
		if seen[ind.Name] {
			probs = append(probs, "duplicate indicator "+ind.Name)
		}
		seen[ind.Name] = true
	}
	sources, _ := s.E.DB.EvSources(ws.ID)
	for _, cs := range in.CriticalSources {
		found := false
		for _, src := range sources {
			found = found || strings.EqualFold(src.Name, cs)
		}
		if !found {
			probs = append(probs, fmt.Sprintf("critical source %q does not exist", cs))
		}
	}
	if in.IntervalSec == 0 {
		in.IntervalSec = 60
	}
	if in.IntervalSec < minIntervalSec {
		probs = append(probs, fmt.Sprintf("interval_sec must be at least %d", minIntervalSec))
	}
	if in.MaxWakes < 0 || in.MaxWakes > maxWakesPerWatch {
		probs = append(probs, fmt.Sprintf("max_wakes must be 0-%d", maxWakesPerWatch))
	}
	if in.AutoWake && in.MaxWakes == 0 {
		probs = append(probs, "auto_wake needs max_wakes above 0: an unbudgeted wake is unrestricted model polling")
	}
	if in.MaxSilenceSec < 0 {
		probs = append(probs, "max_silence_sec cannot be negative")
	}
	var expires int64
	if in.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, in.ExpiresAt)
		if err != nil {
			probs = append(probs, "expires_at must be RFC 3339")
		}
		expires = t.UnixMilli()
	}
	if len(probs) > 0 {
		fail(w, 400, errors.New(strings.Join(probs, "; ")))
		return
	}
	wt, err := s.E.DB.CreateWatch(store.Watch{ProjectID: ws.ID, Name: in.Name, Indicators: in.Indicators, CriticalSources: in.CriticalSources,
		MaxSilenceSec: in.MaxSilenceSec, IntervalSec: in.IntervalSec, ExpiresAt: expires, MaxWakes: in.MaxWakes, AutoWake: in.AutoWake}, in.FromStart, "operator", in.Reason)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, wt)
}

func (s *Server) setWatchStatus(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	id, err := pathID(r, "wid")
	if err != nil {
		fail(w, 400, err)
		return
	}
	var in struct{ Status, Reason string }
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	wt, err := s.E.DB.SetWatchStatus(ws.ID, id, in.Status, "operator", in.Reason)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, wt)
}

func (s *Server) runWatch(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	id, err := pathID(r, "wid")
	if err != nil {
		fail(w, 400, err)
		return
	}
	esc, err := s.E.RunWatchNow(ws, id, time.Now().UnixMilli())
	if err != nil {
		fail(w, 409, err)
		return
	}
	if esc == nil {
		esc = []store.Escalation{}
	}
	wt, _ := s.E.DB.Watch(ws.ID, id)
	writeJSON(w, map[string]any{"watch": wt, "escalations": esc})
}

func (s *Server) watchHits(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	id, err := pathID(r, "wid")
	if err != nil {
		fail(w, 400, err)
		return
	}
	hits, err := s.E.DB.WatchHits(ws.ID, id)
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, hits)
}

func (s *Server) tickIncident(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	if err := s.E.TickProject(ws, time.Now().UnixMilli()); err != nil {
		fail(w, 500, err)
		return
	}
	life, err := s.lifecycleState(ws.ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, life)
}

func (s *Server) registerRemediation(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	var in struct {
		Action      string            `json:"action"`
		Targets     []string          `json:"targets"`
		Identities  []string          `json:"identities"`
		PerformedAt string            `json:"performed_at"` // RFC 3339
		PerformedBy string            `json:"performed_by"`
		Note        string            `json:"note"`
		Criteria    []store.Criterion `json:"criteria"`
		WindowSec   int64             `json:"window_sec"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	t, err := time.Parse(time.RFC3339, in.PerformedAt)
	if err != nil {
		fail(w, 400, errors.New("performed_at must be RFC 3339"))
		return
	}
	inc, err := s.E.DB.Incident(ws.ID)
	if errors.Is(err, store.ErrNoIncident) {
		inc, err = s.E.DB.OpenIncident(ws.ID, "operator")
	}
	if err != nil {
		fail(w, 500, err)
		return
	}
	rem := store.Remediation{ProjectID: ws.ID, Action: in.Action, Targets: in.Targets, Identities: in.Identities, PerformedAt: t.UnixMilli(),
		PerformedBy: in.PerformedBy, Note: in.Note, Criteria: in.Criteria, WindowSec: in.WindowSec, RegisteredBy: "operator"}
	if err := telemetry.ValidateRemediation(rem, inc); err != nil {
		fail(w, 400, err)
		return
	}
	rem, err = s.E.DB.RegisterRemediation(rem)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, rem)
}

func (s *Server) evaluateRemediation(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	id, err := pathID(r, "rid")
	if err != nil {
		fail(w, 400, err)
		return
	}
	rems, err := s.E.DB.Remediations(ws.ID)
	if err != nil {
		fail(w, 500, err)
		return
	}
	inc, err := s.E.DB.Incident(ws.ID)
	if err != nil {
		fail(w, 400, err)
		return
	}
	for _, rem := range rems {
		if rem.ID == id {
			d, changed, err := telemetry.RecordEvaluation(s.E.DB, rem, inc, "operator")
			if err != nil {
				fail(w, 500, err)
				return
			}
			writeJSON(w, map[string]any{"detail": d, "recorded": changed})
			return
		}
	}
	fail(w, 404, fmt.Errorf("no remediation %d in this project", id))
}

func (s *Server) addNote(w http.ResponseWriter, r *http.Request) {
	ws, _, ok := s.telemetryProject(w, r)
	if !ok {
		return
	}
	var in store.Note
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	if len(in.Text) > 4000 {
		fail(w, 400, errors.New("a note is capped at 4000 characters"))
		return
	}
	in.ProjectID, in.Author = ws.ID, "operator"
	n, err := s.E.DB.AddNote(in)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, n)
}

// health answers the container healthcheck: the process serves and the
// database answers. It names nothing about incidents or configuration.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if err := s.E.DB.Ping(); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		writeJSON(w, map[string]string{"status": "database unavailable"})
		return
	}
	writeJSON(w, map[string]string{"status": "ok"})
}
