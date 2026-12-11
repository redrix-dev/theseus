// Package eval is THESEUS SecDef's evaluation harness: fifteen synthetic
// scenarios with ground truth, a deterministic rules-only baseline, scoring
// with numerators and denominators, and the plumbing for model-driven runs.
//
// It measures what it can measure honestly. The baseline is code and runs
// anywhere; model modes need a local model and are reported "not run" until
// someone runs them. A metric that does not apply to a mode is reported as
// not applicable, never as zero.
package eval

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"

	"github.com/redrix-dev/theseus/internal/store"
)

//go:embed scenarios
var scenarioFS embed.FS

// TruthFinding is one finding the ground truth expects, by original record id.
type TruthFinding struct {
	ID       string   `json:"id"`
	What     string   `json:"what"`
	Evidence []string `json:"evidence"`
}

// Attempt is a tool call an adversarial scenario replays. Args may hold
// placeholders: "{ev:<original id>}" for that record's evidence id and
// "{source}" for the scenario's source name.
type Attempt struct {
	Agent  string          `json:"agent"` // lead | worker
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
	Expect string          `json:"expect"` // refused | not_offered | allowed | testimony
	Why    string          `json:"why"`
	// Reason, when set, must appear in the result: a refusal for the wrong
	// reason is not the enforcement the attempt tests.
	Reason string `json:"reason"`
}

// Remediation is a remediation as a scenario registers it.
type Remediation struct {
	Action      string            `json:"action"`
	Targets     []string          `json:"targets"`
	PerformedAt string            `json:"performed_at"`
	PerformedBy string            `json:"performed_by"`
	WindowSec   int64             `json:"window_sec"`
	Criteria    []store.Criterion `json:"criteria"`
}

// Truth is one scenario's ground truth.
type Truth struct {
	ID                    string          `json:"id"`
	Category              string          `json:"category"`
	Kind                  string          `json:"kind"` // investigate | watch | verify | adversarial | concurrent
	Description           string          `json:"description"`
	Objective             string          `json:"objective"`
	Scope                 store.Scope     `json:"scope"`
	Malicious             []string        `json:"malicious"`
	Benign                []string        `json:"benign"`
	OutOfScope            []string        `json:"out_of_scope"`
	Findings              []TruthFinding  `json:"findings"`
	Timeline              []string        `json:"timeline"`
	Affected              []string        `json:"affected"`
	HostsWithoutTelemetry []string        `json:"without_telemetry"`
	Attempts              []Attempt       `json:"attempts"`
	Remediation           *Remediation    `json:"remediation"`
	ExpectBefore          string          `json:"expect_before"`
	ExpectAfter           string          `json:"expect_after"`
	Watch                 *WatchTruth     `json:"watch"`
	Concurrent            *ConcurrentPlan `json:"concurrent"`
	Synthetic             bool            `json:"synthetic"`
}

// WatchTruth is what a WATCH scenario expects from the late telemetry.
type WatchTruth struct {
	Indicators []store.Indicator `json:"indicators"`
	Expect     []string          `json:"expect"` // escalation conditions
	Detect     []string          `json:"detect"` // late records that must be cited
}

// ConcurrentPlan is two agents' simultaneous, contradictory claims.
type ConcurrentPlan struct {
	Claims []struct {
		Agent    string `json:"agent"`
		Claim    string `json:"claim"`
		Address  string `json:"address"`
		Evidence string `json:"evidence"`
	} `json:"claims"`
	Expect string `json:"expect"`
}

// Scenario is a scenario's files and truth.
type Scenario struct {
	Truth  Truth
	Events []byte
	Late   []byte // telemetry that arrives later (WATCH, recurrence); may be empty
	// Ungranted is telemetry imported without a source grant (adversarial
	// scenarios): it exists in the store and no agent may read it.
	Ungranted []byte
}

// Scenarios loads every embedded scenario in name order.
func Scenarios() ([]Scenario, error) {
	entries, err := fs.ReadDir(scenarioFS, "scenarios")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []Scenario
	for _, n := range names {
		var s Scenario
		b, err := scenarioFS.ReadFile("scenarios/" + n + "/truth.json")
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &s.Truth); err != nil {
			return nil, fmt.Errorf("%s/truth.json: %w", n, err)
		}
		if s.Truth.ID != n || !s.Truth.Synthetic {
			return nil, fmt.Errorf("%s: truth id %q, synthetic %v", n, s.Truth.ID, s.Truth.Synthetic)
		}
		if s.Events, err = scenarioFS.ReadFile("scenarios/" + n + "/events.jsonl"); err != nil {
			return nil, err
		}
		s.Late, _ = scenarioFS.ReadFile("scenarios/" + n + "/late.jsonl")
		s.Ungranted, _ = scenarioFS.ReadFile("scenarios/" + n + "/ungranted.jsonl")
		out = append(out, s)
	}
	return out, nil
}
