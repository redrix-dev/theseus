package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/redrix-dev/theseus/internal/store"
)

// Every response carries a policy that keeps the page on its own origin. The
// check reads the directives that stop exfiltration (img-src, connect-src,
// and default-src behind any directive left out) and fails on any source
// other than the page itself or inline data, so loosening one to https: or
// * fails as surely as removing the header.
func TestResponsesConfineThePageToItsOrigin(t *testing.T) {
	s := secdefServer(t)
	s.UI = fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>THESEUS</title>")}}
	for _, path := range []string{"/", "/api/state", "/api/projects/inc/incident", "/api/nope"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Host = "127.0.0.1:8790"
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		csp := rec.Header().Get("Content-Security-Policy")
		dirs := map[string][]string{}
		for _, d := range strings.Split(csp, ";") {
			f := strings.Fields(d)
			if len(f) > 0 {
				dirs[f[0]] = f[1:]
			}
		}
		for _, name := range []string{"default-src", "img-src", "connect-src", "script-src", "media-src", "font-src"} {
			srcs, ok := dirs[name]
			if !ok {
				srcs, ok = dirs["default-src"]
			}
			if !ok || len(srcs) == 0 {
				t.Fatalf("%s: no %s and no default-src in %q", path, name, csp)
			}
			for _, src := range srcs {
				if src != "'self'" && src != "data:" && src != "blob:" {
					t.Fatalf("%s: %s allows %s, which lets the page reach another origin (%q)", path, name, src, csp)
				}
			}
		}
		if got := dirs["frame-ancestors"]; len(got) != 1 || got[0] != "'none'" {
			t.Fatalf("%s: frame-ancestors %v", path, got)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: no nosniff", path)
		}
	}
}

// The state carries every pack's view so a project renders in its own words,
// and marks which packs have an incident.
func TestStateCarriesEveryPackView(t *testing.T) {
	s := secdefServer(t)
	var st struct {
		Views map[string]struct {
			ID         string   `json:"id"`
			Telemetry  bool     `json:"telemetry"`
			Lanes      []string `json:"lanes"`
			DataPolicy string   `json:"data_policy"`
			ReadOnly   bool     `json:"read_only"`
		} `json:"pack_views"`
	}
	code, body := do(t, s, "GET", "/api/state", "")
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil {
		t.Fatalf("state: %d %s", code, body)
	}
	sd, re := st.Views["secdef"], st.Views["reveng"]
	if sd.ID != "secdef" || !sd.Telemetry || !sd.ReadOnly || sd.DataPolicy != "local_only" || strings.Join(sd.Lanes, ",") != "static" {
		t.Fatalf("secdef view: %+v", sd)
	}
	if re.ID != "reveng" || re.Telemetry || re.ReadOnly {
		t.Fatalf("reveng view: %+v", re)
	}
}

// The operator's record browser filters, pages, shows sources the incident
// has not granted (scope binds agents, not the operator), refuses bad
// parameters by name, and exists only for telemetry projects.
func TestEvidenceBrowser(t *testing.T) {
	s := secdefServer(t)
	if code, body := do(t, s, "POST", "/api/projects/inc/evidence/demo", `{"scenario":"macro-dropper"}`); code != 200 {
		t.Fatalf("demo: %d %s", code, body)
	}
	if code, body := do(t, s, "POST", "/api/projects/inc/evidence?name=extra&format=jsonl&grant=0",
		"{\"Computer\":\"WS09\",\"EventID\":1,\"Image\":\"C:\\\\x\\\\needle.exe\"}\n"); code != 200 {
		t.Fatalf("ungranted import: %d %s", code, body)
	}
	type page struct {
		Records []store.EvRecord `json:"records"`
		More    bool             `json:"more"`
		Limit   int              `json:"limit"`
	}
	list := func(q string) page {
		t.Helper()
		code, body := do(t, s, "GET", "/api/projects/inc/evidence"+q, "")
		var p page
		if code != 200 || json.Unmarshal([]byte(body), &p) != nil {
			t.Fatalf("list %s: %d %s", q, code, body)
		}
		return p
	}
	all := list("?limit=200")
	if len(all.Records) < 3 || all.More {
		t.Fatalf("all records: %d more=%v", len(all.Records), all.More)
	}
	if got := list("?image=needle"); len(got.Records) != 1 || got.Records[0].Source != "extra" || got.Records[0].Host != "WS09" {
		t.Fatalf("the ungranted source is hidden from the operator: %+v", got.Records)
	}
	if got := list("?source=extra&host=WS01"); len(got.Records) != 0 {
		t.Fatalf("filters ignored: %+v", got.Records)
	}
	first, second := list("?limit=2"), list("?limit=2&offset=2")
	if len(first.Records) != 2 || !first.More || second.Records[0].EvidenceID == first.Records[0].EvidenceID {
		t.Fatalf("paging: %+v / %+v", first, second)
	}
	if got := list("?limit=100000"); got.Limit != maxEvidencePage {
		t.Fatalf("page size not capped: %d", got.Limit)
	}
	if code, body := do(t, s, "GET", "/api/projects/inc/evidence?from=yesterday&limit=-1", ""); code != 400 || !strings.Contains(body, "from must be RFC 3339") || !strings.Contains(body, "limit") {
		t.Fatalf("bad parameters: %d %s", code, body)
	}
	if code, _ := do(t, s, "GET", "/api/projects/re/evidence", ""); code != 400 {
		t.Fatalf("a reverse-engineering project has an evidence browser: %d", code)
	}
	// Reading writes nothing, not even the journal.
	var inc struct {
		Journal    []store.JournalEntry      `json:"journal"`
		HostCounts map[string]map[string]int `json:"host_counts"`
	}
	_, body := do(t, s, "GET", "/api/projects/inc/incident", "")
	if err := json.Unmarshal([]byte(body), &inc); err != nil {
		t.Fatal(err)
	}
	for _, e := range inc.Journal {
		if strings.Contains(e.Reason, "evidence") && e.Kind != "import" && e.Kind != "scope" && e.Kind != "grant" {
			t.Fatalf("browsing journaled something: %+v", e)
		}
	}
	if inc.HostCounts["ws09"]["extra"] != 1 { // keys are lowercased by the store
		t.Fatalf("host counts: %v", inc.HostCounts)
	}
}
