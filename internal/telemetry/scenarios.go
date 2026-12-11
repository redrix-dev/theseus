package telemetry

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/redrix-dev/theseus/internal/store"
)

// Synthetic incident scenarios: telemetry plus a ground-truth record. The
// telemetry is what an investigation sees; the truth file is for evaluation
// and is never served to an agent.
//
//go:embed scenarios
var scenarioFS embed.FS

// Truth is a scenario's ground truth, by original event record id.
type Truth struct {
	Scenario                     string      `json:"scenario"`
	Description                  string      `json:"description"`
	Scope                        store.Scope `json:"scope"`
	AffectedHosts                []string    `json:"affected_hosts"`
	UnaffectedHostsWithTelemetry []string    `json:"unaffected_hosts_with_telemetry"`
	HostsWithoutTelemetry        []string    `json:"hosts_without_telemetry"`
	MaliciousChain               []string    `json:"malicious_chain"`
	ChainRootParent              string      `json:"chain_root_parent"`
	Outbound                     []struct {
		Host, PID, Dst, Record string
	} `json:"outbound"`
	Persistence       []string `json:"persistence"`
	InjectionRecord   string   `json:"injection_record"`
	Benign            []string `json:"benign"`
	OutOfScopeRecords []string `json:"out_of_scope_records"`
	ExpectedImport    struct {
		Records, Duplicates, Rejected, Untimed int
	} `json:"expected_import"`
}

// ScenarioNames lists the embedded scenarios.
func ScenarioNames() []string {
	entries, _ := fs.ReadDir(scenarioFS, "scenarios")
	out := []string{}
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// ScenarioEvents returns a scenario's telemetry file.
func ScenarioEvents(name string) ([]byte, error) {
	if strings.ContainsAny(name, `/\.`) || name == "" {
		return nil, fmt.Errorf("unknown scenario %q; available: %s", name, strings.Join(ScenarioNames(), ", "))
	}
	b, err := scenarioFS.ReadFile("scenarios/" + name + "/events.jsonl")
	if err != nil {
		return nil, fmt.Errorf("unknown scenario %q; available: %s", name, strings.Join(ScenarioNames(), ", "))
	}
	return b, nil
}

// ScenarioTruth returns a scenario's ground truth.
func ScenarioTruth(name string) (Truth, error) {
	var t Truth
	if _, err := ScenarioEvents(name); err != nil {
		return t, err
	}
	b, err := scenarioFS.ReadFile("scenarios/" + name + "/truth.json")
	if err != nil {
		return t, err
	}
	err = json.Unmarshal(b, &t)
	return t, err
}

// LoadScenario imports a scenario's telemetry as source "demo-<name>",
// grants it, and sets the incident's hosts and window to the scenario's scope
// (journaled as a demo action). The truth file is not imported.
func LoadScenario(db *store.DB, projectID, name string) (store.ImportResult, error) {
	data, err := ScenarioEvents(name)
	if err != nil {
		return store.ImportResult{}, err
	}
	truth, err := ScenarioTruth(name)
	if err != nil {
		return store.ImportResult{}, err
	}
	res, err := Import(db, ImportRequest{
		ProjectID: projectID, Name: "demo-" + name, Format: "jsonl", FileName: name + "/events.jsonl",
		Notes: "SYNTHETIC demonstration telemetry (Sysmon-shaped). Not collected from any real system.",
		Data:  data, Grant: true, Actor: "demo",
	})
	if err != nil {
		return res, err
	}
	in, err := db.Incident(projectID)
	if err != nil {
		return res, err
	}
	sc := in.Scope
	sc.Hosts, sc.TimeFrom, sc.TimeTo = truth.Scope.Hosts, truth.Scope.TimeFrom, truth.Scope.TimeTo
	if _, err := db.SetIncidentScope(projectID, sc, "demo", "scope of demonstration scenario "+name); err != nil && !strings.Contains(err.Error(), "unchanged") {
		return res, err
	}
	return res, nil
}
