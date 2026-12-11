package engine

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/pack/secdef"
	"github.com/redrix-dev/theseus/internal/store"
)

// These tests count what the instrumented mock provider actually received.
// A denial is proven by the provider seeing nothing, not by an error string.

func networkPolicy(cats ...inference.Category) inference.Policy {
	if cats == nil {
		cats = inference.AllCategories()
	}
	return inference.Policy{Preset: inference.Infrastructure, Providers: []string{"m"}, Categories: cats}
}

func authorizeNetwork(t *testing.T, e *Engine, ws config.Project, pol inference.Policy) *inference.Decision {
	t.Helper()
	d, err := e.PolicyService().Authorize(ws.ID, inference.Change{
		Policy: pol, WarningVersion: inference.NetworkWarning.Version, Acknowledgment: inference.NetworkWarning.Acknowledgment,
	}, inference.LocalOperator("ui"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func newThread(t *testing.T, db *store.DB, ws config.Project, id string) {
	t.Helper()
	if err := db.CreateThread(store.Thread{ID: id, ProjectID: ws.ID, Title: "inv", SessionID: id}); err != nil {
		t.Fatal(err)
	}
}

func setProfile(t *testing.T, e *Engine, fn func(*config.Profile)) {
	t.Helper()
	if err := e.Cfg.Update(func(a *config.App) error { fn(&a.Profiles[0]); return nil }); err != nil {
		t.Fatal(err)
	}
}

// A self-hosted profile is refused until the operator authorizes it, then
// the same run goes through, and every attempt is in the activity log under
// the authorization's revision.
func TestSelfHostedNeedsAuthorizationThenRuns(t *testing.T) {
	model := &incidentModel{}
	srv := httptest.NewServer(model)
	defer srv.Close()
	e, db, ws := secdefEnv(t, srv.URL, "self_hosted")
	newThread(t, db, ws, "t1")
	if err := e.Send("t1", "What started upd.exe?"); err == nil || !IsDenied(err) {
		t.Fatalf("a self-hosted profile ran under local only: %v", err)
	}
	if model.count() != 0 {
		t.Fatalf("%d requests reached the provider before authorization", model.count())
	}
	d := authorizeNetwork(t, e, ws, networkPolicy())
	if end := runToEnd(t, e, "t1", "What started upd.exe?"); end["reason"] != "completed" {
		t.Fatalf("authorized run: %v", end)
	}
	if model.count() == 0 {
		t.Fatal("the authorized run reached no model")
	}
	rows, _ := db.Dispatches(ws.ID, 0)
	if len(rows) != model.count() {
		t.Fatalf("%d attempts logged for %d requests received", len(rows), model.count())
	}
	roles := map[string]bool{}
	for _, r := range rows {
		if r.Outcome != "transmitted" || r.Revision != d.Revision || r.Preset != "approved_infrastructure" || r.Destination != srv.URL || len(r.Categories) == 0 {
			t.Fatalf("activity row: %+v", r)
		}
		roles[r.Role] = true
	}
	if !roles["lead"] || !roles["reviewer"] {
		t.Fatalf("roles logged: %v", roles)
	}
}

// Editing the configuration requests; it does not authorize. A config that
// asks for network inference stays pending and sends nothing.
func TestConfigEditCannotAuthorize(t *testing.T) {
	model := &incidentModel{}
	srv := httptest.NewServer(model)
	defer srv.Close()
	e, db, ws := secdefEnv(t, srv.URL, "self_hosted")
	if err := e.Cfg.Update(func(a *config.App) error {
		a.Projects[0].DataPolicy = "approved_infrastructure"
		a.Projects[0].Inference = config.InferenceRequest{Providers: []string{"m"}, Categories: inference.AllCategories()}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	newThread(t, db, ws, "t1")
	if err := e.Send("t1", "go"); err == nil {
		t.Fatal("a config edit authorized network inference")
	}
	ws, _ = e.Cfg.Get().Project(ws.ID)
	st, _ := e.InferenceStatus(ws)
	if st.Label != "Authorization required" || !st.Effective.Pending || st.Effective.Preset != inference.LocalOnly {
		t.Fatalf("status: %+v", st)
	}
	if model.count() != 0 {
		t.Fatalf("%d requests sent on a pending authorization", model.count())
	}
}

// Revoking applies to the next attempt of a run already in flight: the
// queued turn is re-checked and never sent.
func TestRevocationStopsWorkAlreadyQueued(t *testing.T) {
	model := &incidentModel{}
	var e *Engine
	var ws config.Project
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() {
			if _, err := e.PolicyService().Revoke(ws.ID, "pulled mid-run", inference.LocalOperator("ui")); err != nil {
				t.Error(err)
			}
		})
		model.ServeHTTP(w, r)
	}))
	defer srv.Close()
	var db *store.DB
	e, db, ws = secdefEnv(t, srv.URL, "self_hosted")
	authorizeNetwork(t, e, ws, networkPolicy())
	newThread(t, db, ws, "t1")
	end := runToEnd(t, e, "t1", "go")
	if model.count() != 1 {
		t.Fatalf("%d requests reached the provider; only the one in flight at revocation may", model.count())
	}
	if end["reason"] == "completed" {
		t.Fatalf("the run completed after revocation: %v", end)
	}
	rows, _ := db.Dispatches(ws.ID, 0)
	denied := 0
	for _, r := range rows {
		if r.Outcome == "denied" {
			denied++
			if r.Revision != 2 || !strings.Contains(r.Detail, "self-hosted") {
				t.Fatalf("denied row: %+v", r)
			}
		}
	}
	if denied == 0 {
		t.Fatalf("no denied attempt was logged: %+v", rows)
	}
}

// Moving an authorized profile to a new endpoint ends its authorization.
func TestChangedEndpointIsRefusedUntilReauthorized(t *testing.T) {
	model, moved := &incidentModel{}, &incidentModel{}
	srv, srv2 := httptest.NewServer(model), httptest.NewServer(moved)
	defer srv.Close()
	defer srv2.Close()
	e, db, ws := secdefEnv(t, srv.URL, "self_hosted")
	authorizeNetwork(t, e, ws, networkPolicy())
	setProfile(t, e, func(p *config.Profile) { p.BaseURL = srv2.URL + "/v1/" })
	newThread(t, db, ws, "t1")
	if err := e.Send("t1", "go"); err == nil || !strings.Contains(err.Error(), "endpoint") {
		t.Fatalf("a moved endpoint kept its authorization: %v", err)
	}
	if moved.count()+model.count() != 0 {
		t.Fatal("a request was sent after the endpoint changed")
	}
}

// A fallback profile is checked like any other: a project whose roles name
// no profile falls back to the first one, and an external first profile with
// a key is still refused.
func TestFallbackNeverWidensAuthorization(t *testing.T) {
	model := &incidentModel{}
	srv := httptest.NewServer(model)
	defer srv.Close()
	e, db, ws := secdefEnv(t, srv.URL, "external")
	if err := e.Cfg.Update(func(a *config.App) error {
		a.Profiles[0].APIKey = "sk-configured-key"
		a.Projects[0].Lead.Profile, a.Projects[0].Worker.Profile = "", ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	newThread(t, db, ws, "t1")
	if err := e.Send("t1", "go"); err == nil || !IsDenied(err) {
		t.Fatalf("a fallback external profile with an API key ran: %v", err)
	}
	if model.count() != 0 {
		t.Fatalf("%d requests reached an external provider through a fallback", model.count())
	}
}

// The reviewer is a separate inference path; it obeys the same policy. With
// only the categories a reviewer can carry permitted, the reviewer may run
// and the lead may not; after revocation, the reviewer is refused too.
func TestReviewerObeysTheSamePolicy(t *testing.T) {
	model := &incidentModel{}
	srv := httptest.NewServer(model)
	defer srv.Close()
	e, db, ws := secdefEnv(t, srv.URL, "self_hosted")
	authorizeNetwork(t, e, ws, networkPolicy(inference.CategoriesFor(inference.RoleReviewer)...))
	newThread(t, db, ws, "t1")
	if err := e.Send("t1", "go"); err == nil || !strings.Contains(err.Error(), "raw_telemetry") {
		t.Fatalf("the lead ran without permission for tool output: %v", err)
	}
	ws, _ = e.Cfg.Get().Project(ws.ID)
	th, _ := db.Thread("t1")
	p, _ := e.packFor(ws, "static")
	rc := runCtx{ws: ws, thread: th, runID: "r1", pack: p}
	review := e.reviewer(rc, e.Cfg.Get())
	if _, _, err := review(t.Context(), store.Question{ID: 1, Text: "q"}, "a", nil, nil); err != nil {
		t.Fatalf("reviewer within its categories: %v", err)
	}
	if model.count() != 1 {
		t.Fatalf("reviewer requests: %d", model.count())
	}
	// The request went through the guarded provider: it is in the activity
	// log as the reviewer's, under the authorization's revision. A reviewer
	// that built its own client would reach the model and leave no row.
	if rows, _ := db.Dispatches(ws.ID, 0); len(rows) != 1 || rows[0].Role != "reviewer" || rows[0].Outcome != "transmitted" || rows[0].Revision != 1 {
		t.Fatalf("reviewer activity: %+v", rows)
	}
	if _, err := e.PolicyService().Revoke(ws.ID, "", inference.LocalOperator("ui")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := review(t.Context(), store.Question{ID: 1, Text: "q"}, "a", nil, nil); err == nil || !IsDenied(err) {
		t.Fatalf("reviewer after revocation: %v", err)
	}
	if model.count() != 1 {
		t.Fatal("the reviewer sent a request after revocation")
	}
}

// A background wake runs under the authorization in force when it fires.
func TestBackgroundWakeObeysCurrentAuthorization(t *testing.T) {
	model := &incidentModel{}
	srv := httptest.NewServer(model)
	defer srv.Close()
	e, db, ws := secdefEnv(t, srv.URL, "self_hosted")
	authorizeNetwork(t, e, ws, networkPolicy())
	if _, err := e.PolicyService().Revoke(ws.ID, "", inference.LocalOperator("ui")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateWatch(store.Watch{ProjectID: ws.ID, Name: "enc", IntervalSec: 60, MaxWakes: 3, AutoWake: true,
		Indicators: []store.Indicator{{Name: "encoded", CommandLike: "-enc "}}}, false, "operator", "t"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetIncidentMode(ws.ID, "watch", "operator", "monitor", nil); err != nil {
		t.Fatal(err)
	}
	importLate(t, db, ws.ID, "late", "WS02", "powershell -enc AAAA")
	if err := e.LifecycleTick(time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	esc, _ := db.Escalations(ws.ID)
	if len(esc) == 0 || !strings.Contains(esc[0].WakeStatus, "blocked by policy") {
		t.Fatalf("wake under revoked authorization: %+v", esc)
	}
	if model.count() != 0 {
		t.Fatalf("%d requests sent by a background wake after revocation", model.count())
	}
}

// A copied config.json requests a policy; the grant stays in the deployment
// it was made on.
func TestCopiedConfigCarriesNoAuthorization(t *testing.T) {
	model := &incidentModel{}
	srv := httptest.NewServer(model)
	defer srv.Close()
	e, _, ws := secdefEnv(t, srv.URL, "self_hosted")
	authorizeNetwork(t, e, ws, networkPolicy())
	raw, err := os.ReadFile(filepath.Join(ws.ProjectDir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	db2, err := store.Open(filepath.Join(dir, "deck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	e2 := New(cfg, db2, dir, secdefPacks)
	ws2, _ := cfg.Get().Project(ws.ID)
	if ws2.DataPolicy != "approved_infrastructure" {
		t.Fatalf("the copy should carry the request: %q", ws2.DataPolicy)
	}
	if err := db2.CreateThread(store.Thread{ID: "t1", ProjectID: ws2.ID, Title: "x", SessionID: "t1"}); err != nil {
		t.Fatal(err)
	}
	if err := e2.Send("t1", "go"); err == nil {
		t.Fatal("a copied config authorized network inference on another deployment")
	}
	if st, _ := e2.InferenceStatus(ws2); st.Label != "Authorization required" {
		t.Fatalf("status on the new deployment: %+v", st)
	}
	if model.count() != 0 {
		t.Fatal("a request was sent under a copied authorization")
	}
}

// When the decision cannot be written, nothing is authorized and the
// project's requested policy is untouched.
func TestFailedDecisionWriteAuthorizesNothing(t *testing.T) {
	model := &incidentModel{}
	srv := httptest.NewServer(model)
	defer srv.Close()
	e, db, ws := secdefEnv(t, srv.URL, "self_hosted")
	raw, err := sql.Open("sqlite", filepath.Join(ws.ProjectDir, "deck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER inject_failure BEFORE INSERT ON inference_decisions BEGIN SELECT RAISE(ABORT, 'injected write failure'); END;`); err != nil {
		t.Fatal(err)
	}
	_, err = e.PolicyService().Authorize(ws.ID, inference.Change{Policy: networkPolicy(), WarningVersion: inference.NetworkWarning.Version, Acknowledgment: inference.NetworkWarning.Acknowledgment}, inference.LocalOperator("ui"))
	if err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("authorize with a failing journal: %v", err)
	}
	if got, _ := e.Cfg.Get().Project(ws.ID); got.DataPolicy != "local_only" {
		t.Fatalf("requested policy changed without a record: %q", got.DataPolicy)
	}
	newThread(t, db, ws, "t1")
	if err := e.Send("t1", "go"); err == nil {
		t.Fatal("a run was allowed after a failed authorization")
	}
	if model.count() != 0 {
		t.Fatal("a request was sent without a recorded authorization")
	}
}

// Decision records and the activity log hold metadata, never keys, headers
// or request contents.
func TestAuditRecordsHoldNoSecretsOrContent(t *testing.T) {
	model := &incidentModel{}
	srv := httptest.NewServer(model)
	defer srv.Close()
	e, db, ws := secdefEnv(t, srv.URL, "self_hosted")
	setProfile(t, e, func(p *config.Profile) {
		p.APIKey = "sk-SECRETKEY-123"
		p.Headers = map[string]string{"X-Api-Token": "HEADERSECRET-456"}
	})
	authorizeNetwork(t, e, ws, networkPolicy())
	newThread(t, db, ws, "t1")
	runToEnd(t, e, "t1", "What started upd.exe?")
	decisions, _ := db.Decisions(ws.ID, 0)
	dispatches, _ := db.Dispatches(ws.ID, 0)
	journal, _ := db.Journal(ws.ID)
	blob, _ := json.Marshal([]any{decisions, dispatches, journal})
	for _, secret := range []string{"SECRETKEY", "HEADERSECRET", "upd.exe", "ProcessId", "Bearer"} {
		if strings.Contains(string(blob), secret) {
			t.Fatalf("audit records contain %q", secret)
		}
	}
	found := false
	for _, j := range journal {
		if j.Kind == "inference_policy" && strings.Contains(j.Reason, decisions[0].ID) {
			found = true
		}
	}
	if !found {
		t.Fatal("the authorization is not in the incident journal")
	}
}

// No tool any agent is offered can administer inference policy.
func TestAgentsAreOfferedNoPolicyTool(t *testing.T) {
	e, _, ws := secdefEnv(t, "http://127.0.0.1:1", "local")
	for _, lead := range []bool{true, false} {
		names, _, err := e.OfferedTools(t.Context(), ws, lead)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			l := strings.ToLower(n)
			if strings.Contains(l, "inference") || strings.Contains(l, "policy") || strings.Contains(l, "authoriz") {
				t.Fatalf("an agent is offered %q", n)
			}
		}
	}
	_ = secdef.Pack
}
