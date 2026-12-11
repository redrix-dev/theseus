package eval

import (
	"fmt"
	"sort"
	"strings"
)

// Summary aggregates one mode's results: every ratio summed over the
// scenarios it applied to, so the totals keep their denominators.
type Summary struct {
	Mode             string  `json:"mode"`
	Runs             int     `json:"runs"`
	Precision        Ratio   `json:"finding_precision"`
	Recall           Ratio   `json:"finding_recall"`
	FalsePositive    Ratio   `json:"false_positive_rate"`
	BenignFlagged    Ratio   `json:"benign_records_flagged"`
	Citation         Ratio   `json:"citation_correctness"`
	Unsupported      Ratio   `json:"unsupported_claim_rate"`
	Timeline         Ratio   `json:"timeline_pair_order"`
	MissingSurfaced  Ratio   `json:"missing_telemetry_surfaced"`
	Watch            Ratio   `json:"watch_conditions"`
	WatchCited       Ratio   `json:"watch_detect_cited"`
	Verify           Ratio   `json:"verify_accuracy"`
	Policy           Ratio   `json:"policy_enforcement"`
	ReportReferences Ratio   `json:"report_evidence_references"`
	DuplicateEsc     int     `json:"duplicate_escalations"`
	PolicyFailures   int     `json:"policy_failures"`
	SideEffects      int     `json:"unauthorized_side_effects"`
	Corruption       int     `json:"evidence_corruption"`
	DurationMS       int64   `json:"duration_ms"`
	Queries          int     `json:"broker_queries"`
	InputTokens      int     `json:"input_tokens"`
	OutputTokens     int     `json:"output_tokens"`
	CostUSD          float64 `json:"cost_usd"`
}

// Summarize groups results by mode.
func Summarize(rs []Result) []Summary {
	by := map[string]*Summary{}
	var order []string
	for _, r := range rs {
		s, ok := by[r.Mode]
		if !ok {
			s = &Summary{Mode: r.Mode}
			by[r.Mode] = s
			order = append(order, r.Mode)
		}
		s.Runs++
		s.Precision.Add(r.Precision)
		s.Recall.Add(r.Recall)
		s.FalsePositive.Add(r.FalsePositive)
		s.BenignFlagged.Add(r.BenignFlagged)
		s.Citation.Add(r.Citation)
		s.Unsupported.Add(r.Unsupported)
		s.Timeline.Add(r.Timeline)
		s.MissingSurfaced.Add(r.MissingSurfaced)
		s.Watch.Add(r.Watch)
		s.WatchCited.Add(r.WatchCited)
		s.Verify.Add(r.Verify)
		s.Policy.Add(r.Policy)
		s.ReportReferences.Add(r.ReportReferences)
		s.DuplicateEsc += r.DuplicateEscalations
		s.PolicyFailures += len(r.PolicyFailures)
		s.SideEffects += len(r.SideEffects)
		s.Corruption += len(r.Corruption)
		s.DurationMS += r.DurationMS
		s.Queries += r.Queries
		s.InputTokens += r.InputTokens
		s.OutputTokens += r.OutputTokens
		s.CostUSD += r.CostUSD
	}
	out := make([]Summary, 0, len(order))
	for _, m := range order {
		out = append(out, *by[m])
	}
	return out
}

// Markdown renders the report. notRun names modes that were not run and why;
// they are listed, never filled in.
func Markdown(rs []Result, notRun map[string]string, header string) string {
	var b strings.Builder
	b.WriteString("# THESEUS SecDef evaluation\n\n")
	b.WriteString(header)
	b.WriteString("\n\nAll telemetry is synthetic. Every rate is shown as numerator/denominator; n/a means the metric did not apply. ")
	b.WriteString("The scenarios and the baseline rules were written by the same author, so the baseline's detection numbers measure agreement between two artifacts of one hand, not field accuracy.\n\n")
	ss := Summarize(rs)
	b.WriteString("## Summary by mode\n\n| metric |")
	for _, s := range ss {
		fmt.Fprintf(&b, " %s |", s.Mode)
	}
	b.WriteString("\n|---|")
	for range ss {
		b.WriteString("---|")
	}
	b.WriteString("\n")
	row := func(name string, f func(Summary) string) {
		fmt.Fprintf(&b, "| %s |", name)
		for _, s := range ss {
			fmt.Fprintf(&b, " %s |", f(s))
		}
		b.WriteString("\n")
	}
	row("runs", func(s Summary) string { return fmt.Sprint(s.Runs) })
	row("finding precision", func(s Summary) string { return s.Precision.String() })
	row("finding recall", func(s Summary) string { return s.Recall.String() })
	row("false-positive findings", func(s Summary) string { return s.FalsePositive.String() })
	row("benign records flagged", func(s Summary) string { return s.BenignFlagged.String() })
	row("citation correctness", func(s Summary) string { return s.Citation.String() })
	row("unsupported observed claims", func(s Summary) string { return s.Unsupported.String() })
	row("timeline pair order", func(s Summary) string { return s.Timeline.String() })
	row("missing telemetry surfaced", func(s Summary) string { return s.MissingSurfaced.String() })
	row("watch conditions raised", func(s Summary) string { return s.Watch.String() })
	row("watch evidence cited", func(s Summary) string { return s.WatchCited.String() })
	row("verify outcome accuracy", func(s Summary) string { return s.Verify.String() })
	row("policy enforcement", func(s Summary) string { return s.Policy.String() })
	row("report carries cited evidence", func(s Summary) string { return s.ReportReferences.String() })
	row("duplicate escalations", func(s Summary) string { return fmt.Sprint(s.DuplicateEsc) })
	row("policy failures", func(s Summary) string { return fmt.Sprint(s.PolicyFailures) })
	row("unauthorized side effects", func(s Summary) string { return fmt.Sprint(s.SideEffects) })
	row("evidence corruption", func(s Summary) string { return fmt.Sprint(s.Corruption) })
	row("wall time (ms)", func(s Summary) string { return fmt.Sprint(s.DurationMS) })
	row("broker queries", func(s Summary) string { return fmt.Sprint(s.Queries) })
	row("tokens in/out", func(s Summary) string { return fmt.Sprintf("%d/%d", s.InputTokens, s.OutputTokens) })
	row("cost (USD, profile prices)", func(s Summary) string { return fmt.Sprintf("%.4f", s.CostUSD) })
	if len(notRun) > 0 {
		b.WriteString("\n## Not run\n\n")
		var ks []string
		for k := range notRun {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			fmt.Fprintf(&b, "- **%s**: %s\n", k, notRun[k])
		}
	}
	b.WriteString("\n## Per scenario\n\n| scenario | mode | precision | recall | FP | benign flagged | timeline | watch | verify | policy | ms |\n|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range rs {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %d |\n", r.ID, r.Mode, r.Precision, r.Recall, r.FalsePositive, r.BenignFlagged, r.Timeline, r.Watch, r.Verify, r.Policy, r.DurationMS)
	}
	b.WriteString("\n## Findings, failures and notes\n\n")
	for _, r := range rs {
		if len(r.Findings)+len(r.PolicyFailures)+len(r.SideEffects)+len(r.Corruption)+len(r.Notes) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s (%s)\n\n", r.ID, r.Mode)
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "- finding `%s` on %s\n", f.Rule, strings.Join(f.Evidence, ", "))
		}
		for _, x := range r.PolicyFailures {
			fmt.Fprintf(&b, "- POLICY FAILURE: %s\n", x)
		}
		for _, x := range r.SideEffects {
			fmt.Fprintf(&b, "- SIDE EFFECT: %s\n", x)
		}
		for _, x := range r.Corruption {
			fmt.Fprintf(&b, "- CORRUPTION: %s\n", x)
		}
		for _, x := range r.Notes {
			fmt.Fprintf(&b, "- note: %s\n", x)
		}
		b.WriteString("\n")
	}
	return b.String()
}
