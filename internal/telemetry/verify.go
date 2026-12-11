package telemetry

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redrix-dev/theseus/internal/store"
)

// VERIFY compares telemetry before and after a remediation a responder
// reported, against criteria registered with it. Code decides the outcome;
// the vocabulary cannot say "secure", and every outcome carries the statement
// that it is about observed telemetry.

// VerifyStatement accompanies every outcome.
const VerifyStatement = "This outcome evaluates the registered criteria against the telemetry THESEUS holds. It does not establish that the environment is secure: activity outside the granted sources, the target hosts or the observation window was not seen and is not absent."

// verifyCap bounds the records one evaluation reads.
const verifyCap = 20000

// CriterionResult is one criterion's before/after comparison.
type CriterionResult struct {
	Indicator      string   `json:"indicator"`
	Expect         string   `json:"expect"`
	BeforeCount    int      `json:"before_count"`
	AfterCount     int      `json:"after_count"`
	ElsewhereCount int      `json:"elsewhere_after_count"`
	Before         []string `json:"before"`
	After          []string `json:"after"`
	Elsewhere      []string `json:"elsewhere_after"`
	Met            bool     `json:"met"`
}

// TargetCoverage is what the telemetry can say about one target.
type TargetCoverage struct {
	Host          string `json:"host"`
	ThroughMS     int64  `json:"through_ms"`     // newest timed record on the host
	AfterCount    int    `json:"after_count"`    // records after the remediation, in the window
	Untimed       int    `json:"untimed"`        // records that cannot be placed before or after
	Covered       bool   `json:"covered"`        // some telemetry after the remediation
	WindowCovered bool   `json:"window_covered"` // telemetry reaches the end of the window
}

// VerificationDetail is the stored detail of one evaluation.
type VerificationDetail struct {
	Outcome     string            `json:"outcome"`
	Statement   string            `json:"statement"`
	PerformedAt int64             `json:"performed_at"`
	WindowEnd   int64             `json:"window_end"`
	Sources     []string          `json:"sources"`
	Criteria    []CriterionResult `json:"criteria"`
	Coverage    []TargetCoverage  `json:"coverage"`
	Reasons     []string          `json:"reasons"`
	Truncated   bool              `json:"truncated,omitempty"`
}

// ValidateRemediation checks a registration before it is stored.
func ValidateRemediation(r store.Remediation, in store.Incident) error {
	var probs []string
	if !containsFold(store.RemediationActions, r.Action) {
		probs = append(probs, "action must be one of "+strings.Join(store.RemediationActions, ", "))
	}
	if len(r.Targets) == 0 {
		probs = append(probs, "at least one target host is required")
	}
	for _, t := range r.Targets {
		if len(in.Scope.Hosts) > 0 && !containsFold(in.Scope.Hosts, t) {
			probs = append(probs, fmt.Sprintf("target %q is not in the incident scope", t))
		}
	}
	if r.PerformedAt <= 0 {
		probs = append(probs, "performed_at is required (when the responder says the action was done)")
	}
	if strings.TrimSpace(r.PerformedBy) == "" {
		probs = append(probs, "performed_by is required (who reports having done it)")
	}
	if r.WindowSec <= 0 || r.WindowSec > 90*24*3600 {
		probs = append(probs, "window_sec must be between 1 second and 90 days")
	}
	if len(r.Criteria) == 0 {
		probs = append(probs, "at least one criterion is required: without one there is nothing to verify")
	}
	for _, c := range r.Criteria {
		if c.Expect != "absent" && c.Expect != "present" {
			probs = append(probs, fmt.Sprintf("criterion %s: expect must be absent or present", c.Indicator.Name))
		}
		if err := ValidateIndicator(c.Indicator); err != nil {
			probs = append(probs, err.Error())
		}
	}
	if len(probs) > 0 {
		return errors.New(strings.Join(probs, "; "))
	}
	return nil
}

func ids(xs []store.EvRecord) []string {
	out := []string{}
	for i, r := range xs {
		if i == maxEscIDs {
			break
		}
		out = append(out, r.EvidenceID)
	}
	return out
}

// EvaluateRemediation decides a remediation's outcome from the records held.
func EvaluateRemediation(db *store.DB, r store.Remediation, in store.Incident) (VerificationDetail, []string, error) {
	d := VerificationDetail{Statement: VerifyStatement, PerformedAt: r.PerformedAt, WindowEnd: r.PerformedAt + r.WindowSec*1000, Sources: in.Scope.Sources, Criteria: []CriterionResult{}, Coverage: []TargetCoverage{}, Reasons: []string{}}
	if len(in.Scope.Sources) == 0 {
		d.Outcome = "insufficient_evidence"
		d.Reasons = append(d.Reasons, "no source is granted to the incident")
		return d, nil, nil
	}
	from := r.PerformedAt - r.WindowSec*1000
	var recs []store.EvRecord
	for off := 0; ; off += 200 {
		page, more, err := db.EvQuery(r.ProjectID, store.EvFilter{Sources: in.Scope.Sources, Hosts: in.Scope.Hosts, FromMS: max(from, 1), ToMS: d.WindowEnd, TimedOnly: true, OrderByTime: true, Offset: off, Limit: 200})
		if err != nil {
			return d, nil, err
		}
		recs = append(recs, page...)
		if !more {
			break
		}
		if len(recs) >= verifyCap {
			d.Truncated = true
			d.Reasons = append(d.Reasons, fmt.Sprintf("only the first %d records in the comparison window were read", verifyCap))
			break
		}
	}
	isTarget := func(h string) bool { return containsFold(r.Targets, h) }

	for _, t := range r.Targets {
		tc := TargetCoverage{Host: t}
		latest, _, err := db.EvQuery(r.ProjectID, store.EvFilter{Sources: in.Scope.Sources, Host: t, TimedOnly: true, OrderByTime: true, Desc: true, Limit: 1})
		if err != nil {
			return d, nil, err
		}
		if len(latest) == 1 {
			tc.ThroughMS = latest[0].TimeMS
		}
		if tc.Untimed, err = db.CountUntimed(r.ProjectID, in.Scope.Sources, t); err != nil {
			return d, nil, err
		}
		for _, x := range recs {
			if strings.EqualFold(x.Host, t) && x.TimeMS > r.PerformedAt {
				tc.AfterCount++
			}
		}
		// Any timed record after the remediation shows the source still
		// reported for this host, even one past the comparison window.
		tc.Covered = tc.ThroughMS > r.PerformedAt
		tc.WindowCovered = tc.ThroughMS >= d.WindowEnd
		d.Coverage = append(d.Coverage, tc)
	}

	var evidence []string
	anyContinued, anyElsewhere, anyPresentUnmet, anyBaseline := false, false, false, false
	for _, c := range r.Criteria {
		var before, after, elsewhere []store.EvRecord
		for _, x := range recs {
			if !MatchIndicator(c.Indicator, x) {
				continue
			}
			switch {
			case isTarget(x.Host) && x.TimeMS < r.PerformedAt:
				before = append(before, x)
			case isTarget(x.Host) && x.TimeMS > r.PerformedAt:
				after = append(after, x)
			case !isTarget(x.Host) && x.TimeMS > r.PerformedAt:
				elsewhere = append(elsewhere, x)
			}
		}
		cr := CriterionResult{Indicator: c.Indicator.Name, Expect: c.Expect, BeforeCount: len(before), AfterCount: len(after), ElsewhereCount: len(elsewhere),
			Before: ids(before), After: ids(after), Elsewhere: ids(elsewhere)}
		if c.Expect == "absent" {
			cr.Met = len(after) == 0 && len(elsewhere) == 0
			anyContinued = anyContinued || len(after) > 0
			anyElsewhere = anyElsewhere || len(elsewhere) > 0
			anyBaseline = anyBaseline || len(before) > 0
			evidence = append(evidence, cr.After...)
			evidence = append(evidence, cr.Elsewhere...)
		} else {
			cr.Met = len(after) > 0
			anyPresentUnmet = anyPresentUnmet || !cr.Met
			evidence = append(evidence, cr.After...)
		}
		d.Criteria = append(d.Criteria, cr)
	}
	covered, windowCovered := true, true
	for _, tc := range d.Coverage {
		if !tc.Covered {
			covered = false
			d.Reasons = append(d.Reasons, fmt.Sprintf("%s: no telemetry after the remediation time in the granted sources", tc.Host))
		}
		if !tc.WindowCovered {
			windowCovered = false
			d.Reasons = append(d.Reasons, fmt.Sprintf("%s: telemetry reaches %s, before the window ends at %s", tc.Host, msTime(tc.ThroughMS), msTime(d.WindowEnd)))
		}
		if tc.Untimed > 0 {
			d.Reasons = append(d.Reasons, fmt.Sprintf("%s: %d record(s) without a usable timestamp cannot be placed before or after the remediation", tc.Host, tc.Untimed))
		}
	}

	// A positive observation outranks an absence: continued activity is
	// reported even when coverage is incomplete.
	switch {
	case anyContinued:
		d.Outcome = "continued_suspicious_activity"
		d.Reasons = append(d.Reasons, "an indicator expected to be absent was observed on a target after the remediation")
	case anyElsewhere:
		d.Outcome = "contradictory_observations"
		d.Reasons = append(d.Reasons, "an indicator expected to be absent was not observed on the targets after the remediation, but was observed on other in-scope hosts")
	case !covered:
		d.Outcome = "insufficient_evidence"
	case !windowCovered:
		if anyBaseline {
			d.Outcome = "observed_improvement"
			d.Reasons = append(d.Reasons, "indicators observed before the remediation have not been observed since, but the observation window is not yet covered")
		} else {
			d.Outcome = "insufficient_evidence"
			d.Reasons = append(d.Reasons, "no criterion was observed before the remediation, and the window is not yet covered")
		}
	case anyPresentUnmet:
		d.Outcome = "partial_remediation"
		d.Reasons = append(d.Reasons, "absence criteria hold over the window, but an expected control or service was not observed")
	default:
		d.Outcome = "verified_remediation_criteria"
		if !anyBaseline {
			d.Reasons = append(d.Reasons, "criteria hold over the window; none of the absence indicators was observed before the remediation either, so improvement is not shown")
		}
	}
	return d, evidence, nil
}

func msTime(ms int64) string {
	if ms == 0 {
		return "no timed record"
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

// RecordEvaluation evaluates and stores the outcome when it changed.
func RecordEvaluation(db *store.DB, r store.Remediation, in store.Incident, actor string) (VerificationDetail, bool, error) {
	d, evidence, err := EvaluateRemediation(db, r, in)
	if err != nil {
		return d, false, err
	}
	b, _ := json.Marshal(d)
	changed, err := db.RecordVerification(store.Verification{ProjectID: r.ProjectID, RemediationID: r.ID, Outcome: d.Outcome, Detail: b, EvaluatedBy: actor}, evidence)
	return d, changed, err
}
