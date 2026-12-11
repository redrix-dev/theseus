package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func lifecycleServer(t *testing.T) (*Server, string) {
	t.Helper()
	s := secdefServer(t)
	s.E.Inbox = t.TempDir()
	if code, body := do(t, s, "POST", "/api/projects/inc/evidence/demo", `{"scenario":"macro-dropper"}`); code != 200 {
		t.Fatalf("demo: %d %s", code, body)
	}
	return s, s.E.Inbox
}

// Collectors, watches, remediations and notes are operator definitions with
// validated bounds; reverse-engineering projects have none of them.
func TestLifecycleEndpoints(t *testing.T) {
	s, inbox := lifecycleServer(t)
	_ = os.WriteFile(filepath.Join(inbox, "ws01.jsonl"), []byte(`{"Provider":"Microsoft-Windows-Sysmon","EventID":1,"Computer":"WS01","UtcTime":"2026-11-30 11:00:00.000","CommandLine":"powershell -enc AAAA","ProcessId":5}`+"\n"), 0o600)

	refused := []struct{ path, body, want string }{
		{"/api/projects/inc/incident/collectors", `{"source":"tail","format":"jsonl","path":"../deck.db"}`, "leaves the inbox"},
		{"/api/projects/inc/incident/collectors", `{"source":"tail","format":"jsonl","path":"C:/Windows/win.ini"}`, "relative"},
		{"/api/projects/inc/incident/collectors", `{"source":"tail","format":"csv","path":"ws01.jsonl"}`, "cannot be tailed"},
		{"/api/projects/inc/incident/watches", `{"name":"w","indicators":[{"name":"a","command_like":"x"}],"auto_wake":true}`, "unbudgeted wake"},
		{"/api/projects/inc/incident/watches", `{"name":"w","indicators":[{"name":"a","command_like":"x"}],"interval_sec":1}`, "interval_sec"},
		{"/api/projects/inc/incident/watches", `{"name":"w"}`, "at least one indicator"},
		{"/api/projects/inc/incident/remediations", `{"action":"host_isolated","targets":["DC01"],"performed_at":"2026-12-01T12:00:00Z","performed_by":"r","window_sec":60,"criteria":[{"expect":"absent","indicator":{"name":"a","user":"bob"}}]}`, "not in the incident scope"},
		{"/api/projects/inc/incident/remediations", `{"action":"wipe_host","targets":["WS01"],"performed_at":"2026-12-01T12:00:00Z","performed_by":"r","window_sec":60,"criteria":[{"expect":"absent","indicator":{"name":"a","user":"bob"}}]}`, "action must be one of"},
		{"/api/projects/re/incident/watches", `{"name":"w","indicators":[{"name":"a","command_like":"x"}]}`, "telemetry"},
	}
	for _, c := range refused {
		if code, body := do(t, s, "POST", c.path, c.body); code == 200 || !strings.Contains(body, c.want) {
			t.Fatalf("%s %s: %d %s", c.path, c.body, code, body)
		}
	}

	if code, body := do(t, s, "POST", "/api/projects/inc/incident/collectors", `{"source":"tail-ws01","format":"jsonl","path":"ws01.jsonl","grant":true,"reason":"live export"}`); code != 200 {
		t.Fatalf("collector: %d %s", code, body)
	}
	if code, body := do(t, s, "POST", "/api/projects/inc/incident/watches", `{"name":"enc","indicators":[{"name":"encoded","command_like":"-enc "}],"max_wakes":0,"reason":"recurrence"}`); code != 200 {
		t.Fatalf("watch: %d %s", code, body)
	}
	// Run now is refused outside a watching mode.
	if code, body := do(t, s, "POST", "/api/projects/inc/incident/watches/1/run", ``); code != 409 || !strings.Contains(body, "only in watch or verify") {
		t.Fatalf("run in investigate: %d %s", code, body)
	}
	if code, body := do(t, s, "PUT", "/api/projects/inc/incident/mode", `{"mode":"watch","reason":"monitor"}`); code != 200 {
		t.Fatalf("watch mode: %d %s", code, body)
	}
	code, body := do(t, s, "POST", "/api/projects/inc/incident/tick", ``)
	if code != 200 || !strings.Contains(body, `"condition":"indicator_observed"`) || !strings.Contains(body, "ev:tail-ws01:1") {
		t.Fatalf("tick: %d %s", code, body)
	}
	if code, body := do(t, s, "POST", "/api/projects/inc/incident/remediations", `{"action":"persistence_removed","targets":["WS01"],"performed_at":"2026-11-30T10:30:00Z","performed_by":"responder-1","window_sec":3600,"criteria":[{"expect":"absent","indicator":{"name":"encoded","command_like":"-enc "}}]}`); code != 200 {
		t.Fatalf("remediation: %d %s", code, body)
	}
	code, body = do(t, s, "POST", "/api/projects/inc/incident/remediations/1/evaluate", ``)
	if code != 200 || !strings.Contains(body, `"outcome":"continued_suspicious_activity"`) || !strings.Contains(body, "does not establish that the environment is secure") {
		t.Fatalf("evaluate: %d %s", code, body)
	}
	if code, body := do(t, s, "POST", "/api/projects/inc/incident/notes", `{"kind":"recommendation","category":"containment","text":"Consider isolating WS01","disruptive":true}`); code != 200 {
		t.Fatalf("note: %d %s", code, body)
	}
	code, body = do(t, s, "GET", "/api/projects/inc/incident", ``)
	for _, want := range []string{`"collectors":[{`, `"watches":[{`, `"remediations":[{`, `"notes":[{`, `"implemented_modes":["investigate","watch","handoff","verify"]`} {
		if code != 200 || !strings.Contains(body, want) {
			t.Fatalf("state lacks %s: %d %s", want, code, body)
		}
	}
	code, md := do(t, s, "GET", "/api/projects/inc/incident/report?format=md", ``)
	for _, want := range []string{"## Executive summary", "suggested, not performed", "requires review and execution by an authorized responder",
		"Outcome: **continued_suspicious_activity**", "recorded, not performed, by THESEUS", "does not establish that the environment is secure",
		"Watch 1 enc (active)", "indicator_observed"} {
		if code != 200 || !strings.Contains(md, want) {
			t.Fatalf("report lacks %q:\n%s", want, md)
		}
	}
	_, js := do(t, s, "GET", "/api/projects/inc/incident/report?format=json", ``)
	if strings.Contains(js, ": null") {
		t.Fatalf("report JSON has a null list")
	}
	if code, body := do(t, s, "GET", "/api/health", ``); code != 200 || body != "{\"status\":\"ok\"}\n" {
		t.Fatalf("health: %d %q", code, body)
	}
}
