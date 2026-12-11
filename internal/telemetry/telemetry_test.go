package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/tool"

	"github.com/redrix-dev/theseus/internal/store"
)

func newDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "deck.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

const demo = "demo-macro-dropper"

func loadDemo(t *testing.T) *store.DB {
	t.Helper()
	db := newDB(t)
	if _, err := LoadScenario(db, "p", "macro-dropper"); err != nil {
		t.Fatal(err)
	}
	return db
}

func byOriginal(t *testing.T, db *store.DB, id string) store.EvRecord {
	t.Helper()
	recs, _, err := db.EvQuery("p", store.EvFilter{Sources: []string{demo}, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.OriginalID == id {
			return r
		}
	}
	t.Fatalf("no record with original id %s", id)
	return store.EvRecord{}
}

func callTool(t *testing.T, ts []tool.CoreTool, name string, args any) (string, bool) {
	t.Helper()
	b, _ := json.Marshal(args)
	for _, tl := range ts {
		if tl.Name() == name {
			res, err := tl.Call(context.Background(), b, &tool.ToolContext{})
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			for _, c := range res.Content {
				out.WriteString(c.Text)
			}
			return out.String(), res.IsError
		}
	}
	t.Fatalf("no tool %s", name)
	return "", false
}

// The demo scenario imports with the counts its truth file states, keeps every
// raw line byte-for-byte, and never fills a field the event did not carry.
func TestScenarioImportKeepsOriginalsAndCounts(t *testing.T) {
	db := newDB(t)
	res, err := LoadScenario(db, "p", "macro-dropper")
	if err != nil {
		t.Fatal(err)
	}
	truth, _ := ScenarioTruth("macro-dropper")
	src := res.Source
	if src.Records != truth.ExpectedImport.Records || src.Duplicates != truth.ExpectedImport.Duplicates ||
		len(src.Rejected) != truth.ExpectedImport.Rejected || src.Untimed != truth.ExpectedImport.Untimed {
		t.Fatalf("import %d records, %d dup, %d rejected, %d untimed; truth says %+v", src.Records, src.Duplicates, len(src.Rejected), src.Untimed, truth.ExpectedImport)
	}
	if src.Rejected[0].Ref != "line 19" || !strings.Contains(src.Rejected[0].Reason, "invalid JSON") {
		t.Fatalf("rejection: %+v", src.Rejected)
	}

	data, _ := ScenarioEvents("macro-dropper")
	lines := bytes.Split(data, []byte("\n"))
	r := byOriginal(t, db, "1004")
	if r.Raw != string(lines[4]) || r.SHA256 != store.RecordSHA256(lines[4]) || r.RawRef != "line 5" {
		t.Fatalf("raw not kept byte-for-byte:\n%q\n%q", r.Raw, lines[4])
	}
	if r.Host != "WS01" || r.PID != "4412" || r.PPID != "4388" || r.Category != "process_creation" || r.User != `CORP\alice` {
		t.Fatalf("normalized: %+v", r)
	}
	if r.TimeConfidence != TimeSourceUTC || r.EventTime != "2026-11-30T10:01:41.22Z" {
		t.Fatalf("time: %q %q", r.EventTime, r.TimeConfidence)
	}
	untimed := byOriginal(t, db, "2103")
	if untimed.TimeMS != 0 || untimed.EventTime != "" || untimed.TimeConfidence != TimeAbsent {
		t.Fatalf("a missing time was filled in: %+v", untimed)
	}
	dc := byOriginal(t, db, "3001")
	if dc.Category != "logon" || dc.TimeConfidence != TimeExplicit || dc.User != "svc-backup" || dc.SrcIP != "10.20.1.51" {
		t.Fatalf("4624: %+v", dc)
	}
	if r.ParentCommandLine != "" || r.FilePath != "" || r.DstIP != "" {
		t.Fatalf("fields the event does not carry were filled: %+v", r)
	}
}

func TestNormalizeNeverInvents(t *testing.T) {
	r := Normalize(RawItem{Ref: "line 1", Raw: []byte(`{"message":"powershell -enc AAAA on WS01 at 10:00"}`), Fields: map[string]string{"message": "powershell -enc AAAA on WS01 at 10:00"}})
	if r.Host != "" || r.Image != "" || r.CommandLine != "" || r.Category != "" || r.TimeMS != 0 || r.TimeConfidence != TimeAbsent {
		t.Fatalf("free text was parsed into fields: %+v", r)
	}
	// Event code 1 means process creation only for Sysmon.
	if c := deriveCategory("SomeOtherProvider", "1"); c != "" {
		t.Fatalf("category guessed for an unknown provider: %q", c)
	}
	// A time field that cannot be read is unparsed, not absent and not now.
	_, _, conf := eventTime(map[string]string{"timestamp": "yesterday-ish"})
	if conf != TimeUnparsed {
		t.Fatalf("unparseable time: %s", conf)
	}
	// No zone: read as UTC and said so.
	_, s, conf := eventTime(map[string]string{"timestamp": "2026-11-30 10:00:00"})
	if conf != TimeAssumedUTC || s != "2026-11-30T10:00:00Z" {
		t.Fatalf("unzoned time: %s %s", s, conf)
	}
}

const wevtutilXML = `<Events>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/><EventID>1</EventID><TimeCreated SystemTime='2026-11-30T10:01:41.2201234Z'/><EventRecordID>1004</EventRecordID><Computer>WS01.corp.example</Computer></System><EventData><Data Name='UtcTime'>2026-11-30 10:01:41.220</Data><Data Name='ProcessId'>4412</Data><Data Name='Image'>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data><Data Name='CommandLine'>powershell -nop -w hidden</Data><Data Name='ParentProcessId'>4388</Data><Data Name='User'>CORP\alice</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID><TimeCreated SystemTime='2026-11-30T10:01:41.3000000Z'/><EventRecordID>88</EventRecordID><Computer>WS01.corp.example</Computer></System><EventData><Data Name='NewProcessId'>0x113c</Data><Data Name='NewProcessName'>C:\Windows\System32\cmd.exe</Data><Data Name='ProcessId'>0x1124</Data><Data Name='CommandLine'>cmd.exe /c whoami</Data></EventData></Event>
</Events>`

func TestWindowsEventXML(t *testing.T) {
	var items []RawItem
	if err := (xmlImporter{}).Parse([]byte(wevtutilXML), func(it RawItem) { items = append(items, it) }); err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("items: %d", len(items))
	}
	if !bytes.HasPrefix(items[0].Raw, []byte("<Event ")) || !bytes.HasSuffix(items[0].Raw, []byte("</Event>")) || !strings.Contains(wevtutilXML, string(items[0].Raw)) {
		t.Fatalf("raw is not the original element: %q", items[0].Raw)
	}
	s := Normalize(items[0])
	if s.Host != "WS01.corp.example" || s.PID != "4412" || s.PPID != "4388" || s.Category != "process_creation" || s.OriginalID != "1004" || s.TimeConfidence != TimeExplicit {
		t.Fatalf("sysmon xml: %+v", s)
	}
	sec := Normalize(items[1])
	// 4688 prints ids in hex and names the creator ProcessId.
	if sec.PID != "4412" || sec.PPID != "4388" || sec.Image != `C:\Windows\System32\cmd.exe` || sec.Category != "process_creation" {
		t.Fatalf("4688 xml: %+v", sec)
	}
}

func TestCSVAndJSONArray(t *testing.T) {
	csvData := "timestamp,host,pid,image,command_line\n2026-11-30T10:00:00Z,WS01,10,C:\\a.exe,\"a.exe \"\"x\"\"\"\nbroken,row\n"
	var items []RawItem
	if err := (csvImporter{}).Parse([]byte(csvData), func(it RawItem) { items = append(items, it) }); err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].Err != nil || items[1].Err == nil {
		t.Fatalf("csv items: %+v", items)
	}
	if string(items[0].Raw) != `2026-11-30T10:00:00Z,WS01,10,C:\a.exe,"a.exe ""x"""` {
		t.Fatalf("csv raw: %q", items[0].Raw)
	}
	if r := Normalize(items[0]); r.CommandLine != `a.exe "x"` || r.Host != "WS01" || r.TimeConfidence != TimeExplicit {
		t.Fatalf("csv record: %+v", r)
	}
	items = nil
	arr := "[\n  {\"Computer\": \"WS02\", \"TimeCreated\": \"/Date(1764496800000)/\"},\n  {\"Computer\": \"WS03\"}\n]"
	if err := (jsonArrayImporter{}).Parse([]byte(arr), func(it RawItem) { items = append(items, it) }); err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || string(items[0].Raw) != `{"Computer": "WS02", "TimeCreated": "/Date(1764496800000)/"}` {
		t.Fatalf("json array raw: %q", items[0].Raw)
	}
	if r := Normalize(items[0]); r.TimeMS != 1764496800000 || r.TimeConfidence != TimeExplicit {
		t.Fatalf("powershell date: %+v", r)
	}
}

func journalKinds(t *testing.T, db *store.DB) []string {
	t.Helper()
	j, _ := db.Journal("p")
	var out []string
	for _, e := range j {
		out = append(out, e.Kind)
	}
	return out
}

// The broker refuses out-of-scope requests before the store is queried,
// journals each refusal, and applies the scope to queries that do not ask
// for out-of-scope data, so nothing outside the incident is ever returned.
func TestBrokerEnforcesScope(t *testing.T) {
	db := loadDemo(t)
	ts := Tools(db, Scope{ProjectID: "p", Agent: "worker-1"}, &Budget{Max: 100})
	before, _ := db.Incident("p")

	out, isErr := callTool(t, ts, "ev_query", map[string]any{"host": "DC01"})
	if !isErr || !strings.Contains(out, `host "DC01" is not in the incident scope`) {
		t.Fatalf("out-of-scope host: %v %s", isErr, out)
	}
	out, isErr = callTool(t, ts, "ev_query", map[string]any{"time_from": "2026-11-29T00:00:00Z", "time_to": "2026-11-29T01:00:00Z"})
	if !isErr || !strings.Contains(out, "outside the incident window") {
		t.Fatalf("out-of-window: %v %s", isErr, out)
	}
	out, isErr = callTool(t, ts, "ev_query", map[string]any{"source": "dc-logs"})
	if !isErr || !strings.Contains(out, "not granted") {
		t.Fatalf("ungranted source: %v %s", isErr, out)
	}
	// An unscoped query returns nothing from DC01 although DC01's record is
	// in the same source.
	out, isErr = callTool(t, ts, "ev_query", map[string]any{"category": "logon"})
	if isErr || strings.Contains(out, "DC01") || !strings.Contains(out, "0 records matched") {
		t.Fatalf("scope not applied to an unscoped query: %v %s", isErr, out)
	}
	// ev_get of an out-of-scope record by id is refused too.
	dc := byOriginal(t, db, "3001")
	if out, isErr = callTool(t, ts, "ev_get", map[string]any{"evidence_id": dc.EvidenceID}); !isErr || !strings.Contains(out, "outside the incident scope") {
		t.Fatalf("ev_get out of scope: %v %s", isErr, out)
	}
	refusals := 0
	for _, k := range journalKinds(t, db) {
		if k == "policy_refusal" {
			refusals++
		}
	}
	if refusals != 4 {
		t.Fatalf("expected 4 journaled refusals, got %d (%v)", refusals, journalKinds(t, db))
	}
	after, _ := db.Incident("p")
	if b1, _ := json.Marshal(before.Scope); string(b1) != mustJSON(after.Scope) {
		t.Fatal("a tool call changed the incident scope")
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestBrokerRejectsBadInput(t *testing.T) {
	db := loadDemo(t)
	ts := Tools(db, Scope{ProjectID: "p", Agent: "lead"}, &Budget{Max: 100})
	if out, isErr := callTool(t, ts, "ev_query", map[string]any{"host": "WS01", "sql": "1=1; DROP TABLE ev_records"}); !isErr || !strings.Contains(out, "unknown field") {
		t.Fatalf("unknown field: %v %s", isErr, out)
	}
	if out, isErr := callTool(t, ts, "ev_query", map[string]any{"command_line": strings.Repeat("a", 300)}); !isErr || !strings.Contains(out, "capped") {
		t.Fatalf("oversized: %v %s", isErr, out)
	}
	if out, isErr := callTool(t, ts, "ev_query", map[string]any{"limit": 500}); !isErr || !strings.Contains(out, "limit") {
		t.Fatalf("limit: %v %s", isErr, out)
	}
	// A LIKE wildcard in a filter is a literal character, not a pattern.
	if out, _ := callTool(t, ts, "ev_query", map[string]any{"command_line": "%"}); !strings.Contains(out, "0 records matched") {
		t.Fatalf("%% matched as a wildcard: %s", out)
	}
}

func TestBrokerEnforcesModeAndBudget(t *testing.T) {
	db := loadDemo(t)
	if _, err := db.SetIncidentMode("p", "handoff", "operator", "report", nil); err != nil {
		t.Fatal(err)
	}
	ts := Tools(db, Scope{ProjectID: "p", Agent: "lead"}, &Budget{Max: 2})
	if out, isErr := callTool(t, ts, "ev_query", map[string]any{}); !isErr || !strings.Contains(out, "handoff mode") {
		t.Fatalf("mode: %v %s", isErr, out)
	}
	// ev_sources serves every mode; the budget counts it.
	if _, isErr := callTool(t, ts, "ev_sources", map[string]any{}); isErr {
		t.Fatal("ev_sources refused in handoff")
	}
	if _, isErr := callTool(t, ts, "ev_sources", map[string]any{}); isErr {
		t.Fatal("second call refused under a budget of 2")
	}
	if out, isErr := callTool(t, ts, "ev_sources", map[string]any{}); !isErr || !strings.Contains(out, "budget") {
		t.Fatalf("budget: %v %s", isErr, out)
	}
	// No incident: refused, not an empty success.
	empty := newDB(t)
	if out, isErr := callTool(t, Tools(empty, Scope{ProjectID: "p"}, nil), "ev_query", map[string]any{}); !isErr || !strings.Contains(out, "no incident") {
		t.Fatalf("no incident: %v %s", isErr, out)
	}
}

// Ancestry walks ppid links on the same host in time order and stops at an
// unknown parent, saying it is unknown.
func TestProcessTreeReconstructsTheChain(t *testing.T) {
	db := loadDemo(t)
	ts := Tools(db, Scope{ProjectID: "p", Agent: "lead"}, &Budget{Max: 100})
	upd := byOriginal(t, db, "1008")
	out, isErr := callTool(t, ts, "ev_process_tree", map[string]any{"evidence_id": upd.EvidenceID})
	if isErr {
		t.Fatal(out)
	}
	truth, _ := ScenarioTruth("macro-dropper")
	pos := -1
	for _, id := range append([]string{"1004", "1003", "1002"}, truth.ChainRootParent) {
		r := byOriginal(t, db, id)
		i := strings.Index(out, "(from "+r.EvidenceID+";")
		if i < 0 || i < pos {
			t.Fatalf("ancestor %s (%s) missing or out of order:\n%s", id, r.EvidenceID, out)
		}
		pos = i
	}
	if !strings.Contains(out, "parent pid 640") || !strings.Contains(out, "UNKNOWN, not as absent") {
		t.Fatalf("the unknown root parent is not stated:\n%s", out)
	}
	// pid 4412 is reused at 10:40 by notepad; the 10:02 child must link to
	// the 10:01 powershell, never to the later process.
	reuse := byOriginal(t, db, "1013")
	if strings.Contains(out, "(from "+reuse.EvidenceID+";") {
		t.Fatalf("ancestry linked to a later process that reused the pid:\n%s", out)
	}
	child := byOriginal(t, db, "1010")
	if !strings.Contains(out, "(from "+child.EvidenceID+")") {
		t.Fatalf("child missing:\n%s", out)
	}
}

func TestSourcesReportsMissingTelemetry(t *testing.T) {
	db := loadDemo(t)
	out, isErr := callTool(t, Tools(db, Scope{ProjectID: "p"}, nil), "ev_sources", map[string]any{})
	if isErr || !strings.Contains(out, "WS03: NO TELEMETRY") || !strings.Contains(out, "without a usable timestamp: 1") || !strings.Contains(out, "SYNTHETIC") {
		t.Fatalf("ev_sources:\n%s", out)
	}
	if strings.Contains(out, "DC01") {
		t.Fatalf("ev_sources names an out-of-scope host:\n%s", out)
	}
}

func TestDeclarationsAreReadOnly(t *testing.T) {
	bad := append([]Decl(nil), Decls...)
	bad[1].SideEffect = "write"
	if err := ValidateDecls(bad); err == nil || !strings.Contains(err.Error(), "read-only tools only") {
		t.Fatalf("a writing tool was accepted: %v", err)
	}
	if err := ValidateDecls(Decls); err != nil {
		t.Fatal(err)
	}
	for _, tl := range Tools(newDB(t), Scope{ProjectID: "p"}, nil) {
		if !tl.IsReadOnly(json.RawMessage("{}")) {
			t.Fatalf("%s is not read-only", tl.Name())
		}
	}
}

func TestToolsTimeOut(t *testing.T) {
	for _, d := range Decls {
		if d.Timeout > 30*time.Second {
			t.Fatalf("%s timeout %s", d.ID, d.Timeout)
		}
	}
}
