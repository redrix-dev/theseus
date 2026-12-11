package api

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/engine"
	"github.com/redrix-dev/theseus/internal/kb"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/pack/secdef"
	"github.com/redrix-dev/theseus/internal/store"
)

func secdefServer(t *testing.T) *Server {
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
	_ = cfg.Update(func(a *config.App) error {
		inc := config.DefaultProject(secdef.Pack, "incident", "")
		inc.ID = "inc"
		re := config.DefaultProject(reveng.Pack, "binary", "")
		re.ID = "re"
		a.Projects = []config.Project{re, inc}
		return nil
	})
	return &Server{E: engine.New(cfg, db, dir, pack.MustRegistry(reveng.Pack, secdef.Pack))}
}

func do(t *testing.T, s *Server, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:8790"
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// The API refuses every acting lane for a read-only pack with 403, and
// leaves the static lane open.
func TestSecdefAPIRefusesActingLanes(t *testing.T) {
	s := secdefServer(t)
	for _, kind := range []string{"dynamic", "execution"} {
		if code, body := do(t, s, "POST", "/api/projects/inc/threads", `{"kind":"`+kind+`"}`); code != 403 {
			t.Fatalf("%s thread in a read-only pack: %d %s", kind, code, body)
		}
	}
	if code, body := do(t, s, "POST", "/api/projects/inc/threads", `{"kind":"static"}`); code != 200 {
		t.Fatalf("static thread: %d %s", code, body)
	}
	// The reveng project is unchanged.
	if code, body := do(t, s, "POST", "/api/projects/re/threads", `{"kind":"dynamic"}`); code != 200 {
		t.Fatalf("dynamic thread in reveng: %d %s", code, body)
	}
}

func TestIncidentEndpoints(t *testing.T) {
	s := secdefServer(t)
	if code, body := do(t, s, "GET", "/api/projects/re/incident", ""); code != 400 || !strings.Contains(body, "telemetry") {
		t.Fatalf("an incident on a reverse-engineering project: %d %s", code, body)
	}
	if code, body := do(t, s, "POST", "/api/projects/inc/evidence/demo", `{"scenario":"macro-dropper"}`); code != 200 {
		t.Fatalf("demo import: %d %s", code, body)
	}
	data := "{\"Computer\":\"WS01\",\"EventID\":1,\"ProcessId\":7}\n{broken\n"
	code, body := do(t, s, "POST", "/api/projects/inc/evidence?name=upload1&format=jsonl&grant=0", data)
	if code != 200 || !strings.Contains(body, `"records":1`) || !strings.Contains(body, "line 2") {
		t.Fatalf("upload: %d %s", code, body)
	}
	if code, _ := do(t, s, "POST", "/api/projects/inc/evidence?name=Bad%20Name&format=jsonl", data); code != 400 {
		t.Fatalf("a bad source name was accepted: %d", code)
	}

	// A mode outside the lifecycle is refused, not recorded; containment is not one.
	if code, body := do(t, s, "PUT", "/api/projects/inc/incident/mode", `{"mode":"contain","reason":"isolate WS01"}`); code != 400 || !strings.Contains(body, "mode must be one of") {
		t.Fatalf("contain mode: %d %s", code, body)
	}
	if code, body := do(t, s, "PUT", "/api/projects/inc/incident/scope", `{"scope":{"sources":["ghost"]},"reason":"x"}`); code != 400 || !strings.Contains(body, "ghost") {
		t.Fatalf("granting an unknown source: %d %s", code, body)
	}
	if code, body := do(t, s, "PUT", "/api/projects/inc/incident/scope", `{"scope":{"time_from":"yesterday"},"reason":"x"}`); code != 400 {
		t.Fatalf("a bad time: %d %s", code, body)
	}

	code, body = do(t, s, "GET", "/api/projects/inc/incident", "")
	var got struct {
		Incident store.Incident       `json:"incident"`
		Journal  []store.JournalEntry `json:"journal"`
		Sources  []store.EvSource     `json:"sources"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &got) != nil {
		t.Fatalf("incident: %d %s", code, body)
	}
	if got.Incident.Mode != "investigate" || len(got.Sources) != 2 || strings.Join(got.Incident.Scope.Sources, ",") != "demo-macro-dropper" {
		t.Fatalf("incident state: %+v", got)
	}
	if code, body := do(t, s, "GET", "/api/projects/inc/evidence/ev:demo-macro-dropper:9", ""); code != 200 || !strings.Contains(body, `"intact":true`) || !strings.Contains(body, "upd.exe") {
		t.Fatalf("record: %d %s", code, body)
	}
}

// The incident report carries each cited record's original and verifies
// every claim at export time.
func TestIncidentReportPreservesEvidence(t *testing.T) {
	s := secdefServer(t)
	if code, body := do(t, s, "POST", "/api/projects/inc/evidence/demo", `{"scenario":"macro-dropper"}`); code != 200 {
		t.Fatalf("demo: %d %s", code, body)
	}
	tools := kb.Tools(secdef.Pack, s.E.DB, kb.Scope{ProjectID: "inc", ThreadID: "th", Agent: "lead"}, true, nil, nil)
	for _, tl := range tools {
		if tl.Name() == "kb_record_claim" {
			res, err := tl.Call(t.Context(), json.RawMessage(`{"claim":"pid 4412 started upd.exe","confidence":"observed","source":"telemetry","source_ref":"demo-macro-dropper","address":"ev:demo-macro-dropper:9","evidence":"\"ProcessId\":4520,\"ParentProcessId\":4412"}`), nil)
			if err != nil || res.IsError {
				t.Fatalf("record claim: %v %+v", err, res)
			}
		}
	}
	code, body := do(t, s, "GET", "/api/projects/inc/incident/report?format=json", "")
	if code != 200 {
		t.Fatalf("report: %d %s", code, body)
	}
	var rep struct {
		Format    string `json:"format"`
		Performed string `json:"actions_performed"`
		Claims    []struct {
			Verified     bool   `json:"verified_now"`
			Verification string `json:"verification"`
		} `json:"claims"`
		Records     []store.EvRecord `json:"evidence_records"`
		Limitations []string         `json:"limitations"`
		Hosts       []struct {
			Host string `json:"host"`
		} `json:"host_coverage"`
	}
	if err := json.Unmarshal([]byte(body), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Format != "theseus.secdef.incident/1" || !strings.HasPrefix(strings.ToLower(rep.Performed), "none") {
		t.Fatalf("header: %q %q", rep.Format, rep.Performed)
	}
	if len(rep.Claims) != 1 || !rep.Claims[0].Verified || rep.Claims[0].Verification != "record" {
		t.Fatalf("claims: %+v", rep.Claims)
	}
	if len(rep.Records) != 1 || rep.Records[0].EvidenceID != "ev:demo-macro-dropper:9" || !store.RecordIntact(rep.Records[0]) {
		t.Fatalf("cited record not carried intact: %+v", rep.Records)
	}
	if !strings.Contains(strings.Join(rep.Limitations, "\n"), "WS03") {
		t.Fatalf("the host without telemetry is not a stated limitation: %v", rep.Limitations)
	}
	code, md := do(t, s, "GET", "/api/projects/inc/incident/report?format=md", "")
	if code != 200 || !strings.Contains(md, "ev:demo-macro-dropper:9") || !strings.Contains(md, `"ParentProcessId":4412`) {
		t.Fatalf("markdown report: %d %.600s", code, md)
	}
}
