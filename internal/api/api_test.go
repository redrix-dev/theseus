package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/engine"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/store"
)

func newServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dir, "deck.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &Server{E: engine.New(cfg, db, dir, pack.MustRegistry(reveng.Pack))}
}

// An unknown API path is a 404. The single-page fallback used to answer it
// with index.html and a 200, which turned a renamed route into a client that
// looked successful while nothing happened.
func TestUnknownAPIPathIs404(t *testing.T) {
	s := newServer(t)
	s.UI = fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<!doctype html>spa")}}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/workspaces/w/tools", nil)
	req.Host = "127.0.0.1:8790"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("dead API route: %d %s", rec.Code, rec.Body)
	}

	// The SPA still serves its own paths.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/threads/42", nil)
	req.Host = "127.0.0.1:8790"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "spa") {
		t.Fatalf("ui route: %d %s", rec.Code, rec.Body)
	}
}

func get(t *testing.T, s *Server, path string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", path, nil)
	req.Host = "127.0.0.1:8790"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
	}
	return rec.Body.String()
}

// A fresh install has no profiles or projects. The UI calls array methods
// on every list in /api/state, so none may be null. This is the first thing
// a new user loads; it rendered a blank page on Windows before the fix.
func TestFreshStateHasNoNullLists(t *testing.T) {
	s := newServer(t)
	body := get(t, s, "/api/state")
	if strings.Contains(body, "null") {
		t.Fatalf("fresh /api/state contains null: %s", body)
	}

	// A project saved with missing lists (hand-edited config, older version).
	_ = s.E.Cfg.Update(func(a *config.App) error {
		a.Projects = []config.Project{{ID: "w", Name: "bare"}}
		return nil
	})
	body = get(t, s, "/api/state")
	for _, k := range []string{`"mcp":null`, `"tools":null`, `"projects":null`} {
		if strings.Contains(body, k) {
			t.Fatalf("/api/state contains %s: %s", k, body)
		}
	}
}

func TestStateIncludesPackDisclosureLabel(t *testing.T) {
	s := newServer(t)
	var state struct {
		Pack struct {
			DisclosureLabel string `json:"disclosure_label"`
		} `json:"pack"`
	}
	if err := json.Unmarshal([]byte(get(t, s, "/api/state")), &state); err != nil {
		t.Fatal(err)
	}
	if state.Pack.DisclosureLabel != reveng.Pack.DisclosureLabel {
		t.Fatalf("disclosure label = %q, want %q", state.Pack.DisclosureLabel, reveng.Pack.DisclosureLabel)
	}
}

// The KB endpoint speaks the 2c vocabulary and nothing else. A UI left on the
// old keys would render empty lists, which looks like lost data.
func TestKbEndpointUsesTheNewVocabulary(t *testing.T) {
	s := newServer(t)
	if err := s.E.Cfg.Update(func(a *config.App) error {
		a.Projects = []config.Project{{ID: "w", Name: "p"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	obj := store.Objective{ProjectID: "w", ThreadID: "t", RunID: "r", Title: "what does main call"}
	if err := s.E.DB.AddObjective(&obj); err != nil {
		t.Fatal(err)
	}
	q := store.Question{ProjectID: "w", ThreadID: "t", ObjectiveID: obj.ID, Text: "what does main call?"}
	if err := s.E.DB.AddQuestion(&q); err != nil {
		t.Fatal(err)
	}
	c := store.Claim{ProjectID: "w", ThreadID: "t", Claim: "main calls FUN_1", Confidence: "observed", Source: "decompiler", Address: "0x1", Evidence: "FUN_1();"}
	if err := s.E.DB.AddClaim(&c); err != nil {
		t.Fatal(err)
	}
	if err := s.E.DB.SetQuestionRefusal("w", q.ID, "the quote is absent", store.RefusalTrace{
		Stage: "evidence", ClaimIDs: []int64{c.ID}, Issues: []store.RefusalIssue{{ClaimID: c.ID, Message: "the quote is absent"}},
	}); err != nil {
		t.Fatal(err)
	}

	var body struct {
		Objectives []store.Objective `json:"objectives"`
		Questions  []questionView    `json:"questions"`
		Claims     []store.Claim     `json:"claims"`
		Coverage   []store.Coverage  `json:"coverage"`
	}
	if err := json.Unmarshal([]byte(get(t, s, "/api/projects/w/kb")), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Objectives) != 1 || body.Objectives[0].Title != "what does main call" {
		t.Fatalf("objectives: %+v", body.Objectives)
	}
	if len(body.Questions) != 1 || body.Questions[0].ObjectiveID != obj.ID {
		t.Fatalf("questions: %+v", body.Questions)
	}
	trace := body.Questions[0].RefusalTrace
	if trace == nil || trace.Stage != "evidence" || len(trace.Issues) != 1 || trace.Issues[0].ClaimID != c.ID {
		t.Fatalf("operator refusal trace: %+v", trace)
	}
	agentPayload, err := json.Marshal(body.Questions[0].Question)
	if err != nil || strings.Contains(string(agentPayload), "refusal_trace") {
		t.Fatalf("operator trace must stay out of bare question payloads: %s (%v)", agentPayload, err)
	}
	if len(body.Claims) != 1 || body.Claims[0].Claim != "main calls FUN_1" {
		t.Fatalf("claims: %+v", body.Claims)
	}
}

func TestSharedConnectionReusesStoredKey(t *testing.T) {
	const token = "synthetic-test-key"
	type modelRequest struct {
		Model       string  `json:"model"`
		Temperature float64 `json:"temperature"`
	}
	requests := make(chan modelRequest, 4)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("provider did not receive the shared connection URL and credential")
		}
		var req modelRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		requests <- req
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"sample"},"finish_reason":"stop"}]}`))
	}))
	defer provider.Close()
	base := provider.URL + "/v1"
	s := newServer(t)
	if err := s.E.Cfg.Update(func(a *config.App) error {
		a.Profiles = []config.Profile{{Name: "saved", Format: "openai", BaseURL: base, APIKey: token, Model: "alpha"}}
		a.Projects = []config.Project{{ID: "w", Lead: config.Role{Profile: "saved"}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, payload any, want int) string {
		t.Helper()
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(string(data)))
		req.Host = "127.0.0.1:8790"
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s returned %d, want %d", path, rec.Code, want)
		}
		if strings.Contains(rec.Body.String(), token) {
			t.Fatalf("%s returned the saved key", path)
		}
		return rec.Body.String()
	}
	profile := func(name, model string, temp float64) profileEdit {
		return profileEdit{profileView: profileView{Profile: config.Profile{
			Name: name, ConnectionID: "provider", Model: model, Format: "openai",
			Temperature: &temp, NonStreaming: true,
		}}}
	}
	profiles := []profileEdit{profile("Primary", "alpha", 0.2), profile("Secondary", "beta", 0.7)}
	profiles[0].OriginalName = "saved"
	connection := connectionEdit{
		connectionView: connectionView{Connection: config.Connection{ID: "provider", Name: "Provider", BaseURL: base}},
		FromProfile:    "saved",
	}
	save := func(want int) string {
		return request(http.MethodPut, "/api/models", map[string]any{
			"profiles": profiles, "connections": []connectionEdit{connection},
		}, want)
	}
	connection.BaseURL = base + "/different"
	save(http.StatusBadRequest)
	connection.BaseURL = base + "/"
	body := save(http.StatusOK)
	if !strings.Contains(body, `"has_key":true`) {
		t.Fatal("saved key state was missing")
	}
	a := s.E.Cfg.Get()
	if a.Projects[0].Lead.Profile != "Primary" || a.Profiles[0].APIKey != "" || a.Connections[0].APIKey != token {
		t.Fatal("saved key was not transferred to the connection or the role assignment did not follow the rename")
	}
	connection.FromProfile = ""
	profiles[0].OriginalName = "Primary"
	save(http.StatusOK)
	for i, p := range profiles {
		request(http.MethodPost, "/api/profiles/probe", p, http.StatusOK)
		select {
		case got := <-requests:
			want := modelRequest{Model: p.Model, Temperature: *p.Temperature}
			if got != want {
				t.Fatalf("probe %d sent model settings %+v, want %+v", i, got, want)
			}
		default:
			t.Fatalf("probe %d did not reach the provider", i)
		}
	}
	connection.BaseURL = base + "/different"
	save(http.StatusBadRequest)
}

// Saving a project that names a pack this binary does not have is refused at
// the point of the mistake, not at the next run.
func TestUnknownPackCannotBeSaved(t *testing.T) {
	s := newServer(t)
	_ = s.E.Cfg.Update(func(a *config.App) error {
		a.Projects = []config.Project{{ID: "w", Name: "p", Pack: "reveng"}}
		return nil
	})
	body := `{"id":"w","name":"p","pack":"ghost","project_dir":""}`
	req := httptest.NewRequest("PUT", "/api/projects/w", strings.NewReader(body))
	req.Host = "127.0.0.1:8790"
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "ghost") {
		t.Fatalf("unknown pack must be refused by name: %d %s", rec.Code, rec.Body)
	}
	if got, _ := s.E.Cfg.Get().Project("w"); got.Pack != "reveng" {
		t.Fatalf("the saved project changed: %+v", got)
	}
}

// 5c: the pack's threshold gates promotion, never recording. Mutation: ignoring
// MinimumVerified lets a low assessment be submitted.
func TestAssessmentGateBlocksPromotion(t *testing.T) {
	s := newServer(t)
	gate := &pack.Pack{
		ID: "gated", Name: "gated",
		Provenance:        []pack.Provenance{{ID: "quote", ProofCapable: true, DirectAllowed: true}},
		Outcomes:          []pack.Outcome{{ID: "read"}},
		AssertionStatuses: []string{"candidate", "reported"},
		Assessment:        pack.Assessment{Levels: []string{"low", "medium", "high"}, MinimumVerified: 3},
	}
	if err := s.E.Cfg.Update(func(a *config.App) error {
		a.Projects = []config.Project{{ID: "w", Name: "p", Pack: "gated"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.E.Packs = pack.MustRegistry(reveng.Pack, gate)

	a := store.Assertion{ProjectID: "w", Title: "t", Summary: "s", Assessment: "low", Status: "candidate", ClaimIDs: []int64{}}
	if err := s.E.DB.AddAssertion(&a); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("PUT", "/api/projects/w/assertions/"+itoa(a.ID)+"/status", strings.NewReader(`{"status":"reported"}`))
	req.Host = "127.0.0.1:8790"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "high") {
		t.Fatalf("a low assessment must not be promoted below the threshold: %d %s", rec.Code, rec.Body)
	}
	// At the threshold it moves, and submission metadata is recorded.
	a2 := store.Assertion{ProjectID: "w", Title: "t2", Summary: "s", Assessment: "high", Status: "candidate", ClaimIDs: []int64{}}
	if err := s.E.DB.AddAssertion(&a2); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("PUT", "/api/projects/w/assertions/"+itoa(a2.ID)+"/status", strings.NewReader(`{"status":"reported"}`))
	req.Host = "127.0.0.1:8790"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("at the threshold: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("PUT", "/api/projects/w/assertions/"+itoa(a2.ID)+"/submission", strings.NewReader(`{"program":"acme","response":"triaged"}`))
	req.Host = "127.0.0.1:8790"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("submission: %d %s", rec.Code, rec.Body)
	}
	got, _ := s.E.DB.Assertion("w", a2.ID)
	if got.Program != "acme" || got.Response != "triaged" || got.SubmittedAt == 0 {
		t.Fatalf("submission metadata: %+v", got)
	}
}
