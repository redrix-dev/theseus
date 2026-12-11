// Package incident assembles the handoff record of an incident: what is
// established, on which evidence, what is unresolved, and what was never
// visible. It is built entirely by code from the store; no model writes it.
package incident

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/redrix-dev/theseus/internal/kb"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/store"
)

// Report is the machine-readable incident export. Every claim carries the
// verification state computed at export time, and every telemetry claim its
// evidence record (raw content and digest), so a reader can reconstruct how
// each conclusion was reached without this harness.
type Report struct {
	Format       string               `json:"format"` // "theseus.secdef.incident/1"
	GeneratedAt  string               `json:"generated_at"`
	ProjectID    string               `json:"project_id"`
	Project      string               `json:"project"`
	Pack         string               `json:"pack"`
	Incident     store.Incident       `json:"incident"`
	Performed    string               `json:"actions_performed"`
	Sources      []store.EvSource     `json:"sources"`
	HostCoverage []HostCoverage       `json:"host_coverage"`
	Findings     []Finding            `json:"findings"`
	Questions    []Question           `json:"questions"`
	Claims       []Claim              `json:"claims"`
	Conflicts    []store.Conflict     `json:"conflicts"`
	Coverage     []store.Coverage     `json:"coverage"`
	Records      []store.EvRecord     `json:"evidence_records"` // every record a claim cites
	Journal      []store.JournalEntry `json:"journal"`
	Limitations  []string             `json:"limitations"`
	Models       []ModelUse           `json:"models"`

	// HANDOFF sections, computed from the same store.
	Summary         []string           `json:"executive_summary"`
	Timeline        []TimelineEntry    `json:"timeline"`
	Assets          []Asset            `json:"assets"`
	Identities      []Identity         `json:"identities"`
	Hypotheses      []Claim            `json:"hypotheses"` // inferred claims: conclusions, not observations
	Recommendations []Recommendation   `json:"recommendations"`
	Annotations     []store.Note       `json:"annotations"`
	Watches         []store.Watch      `json:"watches"`
	Escalations     []store.Escalation `json:"escalations"`
	Remediations    []Remediation      `json:"remediations"`
}

// HostCoverage is one in-scope (or observed) host and the granted sources
// holding records for it. Empty Sources means no telemetry.
type HostCoverage struct {
	Host    string         `json:"host"`
	Sources map[string]int `json:"sources"`
}

// Claim is a stored claim with its export-time verification.
type Claim struct {
	store.Claim
	Verified     bool   `json:"verified_now"`
	Verification string `json:"verification"` // record | recorded | artifact | testimony | inferred
	Reason       string `json:"reason,omitempty"`
	RecordIntact *bool  `json:"record_intact,omitempty"`
}

// Finding is a stored finding and its cited claims' ids.
type Finding struct {
	store.Assertion
	AllCitedVerified bool `json:"all_cited_verified_now"`
}

// Question is a question with its state.
type Question struct {
	store.Question
}

// ModelUse is which provider and model processed this incident's data.
type ModelUse struct {
	Agent   string `json:"agent"`
	Profile string `json:"profile"`
	Model   string `json:"model"`
	Calls   int    `json:"calls"`
}

// Build assembles the report. p is the project's pack resolved for the
// static lane (it decides which provenance is record-bound).
func Build(db *store.DB, p *pack.Pack, projectID, projectName string) (Report, error) {
	r := Report{
		Format: "theseus.secdef.incident/1", GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		ProjectID: projectID, Project: projectName, Pack: p.ID,
		Performed: "none: this harness is read-only. It imported evidence, ran queries against it and recorded conclusions. It performed no containment, remediation or change on any system. Remediations listed below were reported by responders and are recorded, not performed, by THESEUS.",
	}
	in, err := db.Incident(projectID)
	if err != nil {
		return r, err
	}
	r.Incident = in
	if r.Sources, err = db.EvSources(projectID); err != nil {
		return r, err
	}
	counts, err := db.HostCounts(projectID, in.Scope.Sources)
	if err != nil {
		return r, err
	}
	hosts := append([]string(nil), in.Scope.Hosts...)
	if len(hosts) == 0 {
		for h := range counts {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
	}
	for _, h := range hosts {
		per := counts[strings.ToLower(h)]
		if per == nil {
			per = map[string]int{}
		}
		r.HostCoverage = append(r.HostCoverage, HostCoverage{Host: h, Sources: per})
	}

	claims, err := db.Claims(projectID, "")
	if err != nil {
		return r, err
	}
	sort.Slice(claims, func(i, j int) bool { return claims[i].ID < claims[j].ID })
	byID := map[int64]Claim{}
	cited := map[string]bool{}
	for _, c := range claims {
		ec := Claim{Claim: c}
		if c.Confidence != "observed" {
			ec.Verification = "inferred"
		} else {
			st := kb.CheckEvidence(p, db, c)
			ec.Verified = st.Verified
			switch {
			case st.FromRecord:
				ec.Verification = "record"
			case st.FromRecorded:
				ec.Verification = "recorded"
			case st.FromArtifact:
				ec.Verification = "artifact"
			default:
				ec.Verification, ec.Reason = "testimony", st.Reason
			}
		}
		if prov, ok := p.Source(c.Source); ok && prov.RequiresRecord && c.Address != "" {
			if rec, err := db.EvRecord(projectID, c.Address); err == nil {
				intact := store.RecordIntact(rec)
				ec.RecordIntact = &intact
				if !cited[rec.EvidenceID] {
					cited[rec.EvidenceID] = true
					r.Records = append(r.Records, rec)
				}
			}
		}
		byID[c.ID] = ec
		r.Claims = append(r.Claims, ec)
	}

	findings, err := db.Assertions(projectID)
	if err != nil {
		return r, err
	}
	for _, f := range findings {
		all := len(f.ClaimIDs) > 0
		for _, id := range f.ClaimIDs {
			if !byID[id].Verified {
				all = false
			}
		}
		r.Findings = append(r.Findings, Finding{Assertion: f, AllCitedVerified: all})
	}
	qs, err := db.Questions(projectID)
	if err != nil {
		return r, err
	}
	for _, q := range qs {
		r.Questions = append(r.Questions, Question{q})
	}
	if r.Conflicts, err = db.Conflicts(projectID); err != nil {
		return r, err
	}
	if r.Coverage, err = db.CoverageList(projectID); err != nil {
		return r, err
	}
	if r.Journal, err = db.Journal(projectID); err != nil {
		return r, err
	}
	calls, err := db.Calls(projectID, "")
	if err == nil {
		use := map[string]*ModelUse{}
		for _, c := range calls {
			k := c.Agent + "|" + c.Profile + "|" + c.Model
			if use[k] == nil {
				use[k] = &ModelUse{Agent: c.Agent, Profile: c.Profile, Model: c.Model}
			}
			use[k].Calls++
		}
		for _, u := range use {
			r.Models = append(r.Models, *u)
		}
		sort.Slice(r.Models, func(i, j int) bool { return r.Models[i].Agent+r.Models[i].Model < r.Models[j].Agent+r.Models[j].Model })
	}
	if err := addHandoff(db, &r); err != nil {
		return r, err
	}
	r.Limitations = limitations(r)
	normalize(&r)
	return r, nil
}

// limitations are computed, not written: each one is a fact about the record.
func limitations(r Report) []string {
	out := []string{
		"Conclusions cover only the telemetry imported and granted to this incident. Events that were not collected, are outside the exported time range or retention, or are in sources not granted were never visible; their absence here is not evidence that they did not occur.",
		"No finding or verification in this report establishes that any system is clean or secure.",
	}
	for _, h := range r.HostCoverage {
		if len(h.Sources) == 0 {
			out = append(out, fmt.Sprintf("Host %s is in scope but has no records in any granted source: nothing is known about it.", h.Host))
		}
	}
	for _, s := range r.Sources {
		if s.Untimed > 0 {
			out = append(out, fmt.Sprintf("Source %s has %d records without a usable timestamp; they are absent from timelines and time-bounded queries.", s.Name, s.Untimed))
		}
		if len(s.Rejected) > 0 {
			out = append(out, fmt.Sprintf("Source %s had %d input items that could not be read; they are listed on the source with reasons.", s.Name, len(s.Rejected)))
		}
	}
	testimony := 0
	for _, c := range r.Claims {
		if c.Verification == "testimony" {
			testimony++
		}
		if c.RecordIntact != nil && !*c.RecordIntact {
			out = append(out, fmt.Sprintf("Claim %d cites %s, whose raw content no longer matches its stored SHA-256.", c.ID, c.Address))
		}
	}
	if testimony > 0 {
		out = append(out, fmt.Sprintf("%d observed claim(s) are testimony: their quotes did not verify against the cited record and they prove nothing.", testimony))
	}
	open := 0
	for _, q := range r.Questions {
		if q.Status != "proven" {
			open++
		}
	}
	if open > 0 {
		out = append(out, fmt.Sprintf("%d question(s) remain open.", open))
	}
	for _, c := range r.Conflicts {
		if c.Status == "open" {
			out = append(out, fmt.Sprintf("Conflict %d (%s) is unresolved; neither claim can prove.", c.ID, c.Subject))
		}
	}
	return out
}

// normalize replaces nil lists with empty ones: the UI and other readers
// iterate them.
func normalize(r *Report) {
	if r.Sources == nil {
		r.Sources = []store.EvSource{}
	}
	if r.HostCoverage == nil {
		r.HostCoverage = []HostCoverage{}
	}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Questions == nil {
		r.Questions = []Question{}
	}
	if r.Claims == nil {
		r.Claims = []Claim{}
	}
	if r.Conflicts == nil {
		r.Conflicts = []store.Conflict{}
	}
	if r.Coverage == nil {
		r.Coverage = []store.Coverage{}
	}
	if r.Records == nil {
		r.Records = []store.EvRecord{}
	}
	if r.Journal == nil {
		r.Journal = []store.JournalEntry{}
	}
	if r.Models == nil {
		r.Models = []ModelUse{}
	}
	if r.Summary == nil {
		r.Summary = []string{}
	}
	if r.Timeline == nil {
		r.Timeline = []TimelineEntry{}
	}
	if r.Assets == nil {
		r.Assets = []Asset{}
	}
	if r.Identities == nil {
		r.Identities = []Identity{}
	}
	if r.Hypotheses == nil {
		r.Hypotheses = []Claim{}
	}
	if r.Recommendations == nil {
		r.Recommendations = []Recommendation{}
	}
	if r.Annotations == nil {
		r.Annotations = []store.Note{}
	}
	if r.Watches == nil {
		r.Watches = []store.Watch{}
	}
	if r.Escalations == nil {
		r.Escalations = []store.Escalation{}
	}
	if r.Remediations == nil {
		r.Remediations = []Remediation{}
	}
}

// JSON renders the machine-readable export.
func (r Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// Markdown renders the human-readable export from the same data.
func (r Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Incident report: %s\n\n", r.Project)
	fmt.Fprintf(&b, "Generated %s by THESEUS (%s pack). Mode: **%s**.\n\n", r.GeneratedAt, r.Pack, r.Incident.Mode)
	fmt.Fprintf(&b, "**Actions performed:** %s\n\n", r.Performed)

	b.WriteString("## Executive summary\n\n")
	for _, l := range r.Summary {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	b.WriteString("\n## Scope\n\n")
	s := r.Incident.Scope
	fmt.Fprintf(&b, "- Hosts: %s\n- Identities: %s\n- Window: %s to %s\n- Granted sources: %s\n\n",
		listOr(s.Hosts, "no host restriction"), listOr(s.Identities, "none named"), orOpen(s.TimeFrom), orOpen(s.TimeTo), listOr(s.Sources, "none"))

	b.WriteString("## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("No finding has been recorded.\n\n")
	}
	claims := map[int64]Claim{}
	for _, c := range r.Claims {
		claims[c.ID] = c
	}
	for _, f := range r.Findings {
		state := "every cited claim verifies at export time"
		if !f.AllCitedVerified {
			state = "NOT every cited claim verifies at export time"
		}
		fmt.Fprintf(&b, "### [%s] %s\n\nStatus: %s; %s.\n\n%s\n\nCited claims:\n\n", strings.ToUpper(orDefault(f.Assessment, "informational")), f.Title, f.Status, state, f.Summary)
		for _, id := range f.ClaimIDs {
			writeClaim(&b, claims[id])
		}
		b.WriteString("\n")
	}

	b.WriteString("## Questions\n\n")
	for _, q := range r.Questions {
		fmt.Fprintf(&b, "- **Q%d (%s)** %s\n", q.ID, q.Status, q.Text)
		if q.Answer != "" {
			fmt.Fprintf(&b, "  - Answer: %s (claims %v)\n", q.Answer, q.ProofClaims)
		}
		if q.Status != "proven" && q.LastRefusal != "" {
			fmt.Fprintf(&b, "  - Last refusal: %s\n", q.LastRefusal)
		}
	}
	if len(r.Questions) == 0 {
		b.WriteString("None.\n")
	}

	b.WriteString("\n## All claims\n\nObserved claims verified against their evidence record are marked `record`; `testimony` did not verify; `inferred` is a conclusion, not an observation.\n\n")
	for _, c := range r.Claims {
		writeClaim(&b, c)
	}

	b.WriteString("\n## Conflicts\n\n")
	if len(r.Conflicts) == 0 {
		b.WriteString("None recorded.\n")
	}
	for _, c := range r.Conflicts {
		fmt.Fprintf(&b, "- Conflict %d (%s): claims %d and %d — %s %s\n", c.ID, c.Status, c.ClaimA, c.ClaimB, c.Subject, c.Resolution)
	}

	b.WriteString("\n## Investigation coverage\n\n")
	if len(r.Coverage) == 0 {
		b.WriteString("No coverage was recorded: nothing below is examined.\n")
	}
	for _, c := range r.Coverage {
		fmt.Fprintf(&b, "- %s: **%s** %s\n", c.Surface, c.Outcome, c.Note)
	}

	b.WriteString("\n## Telemetry\n\n")
	for _, src := range r.Sources {
		fmt.Fprintf(&b, "- %s (%s, %s): %d records, %d duplicates skipped, %d rejected, %d without timestamps; file %s sha256 %s\n",
			src.Name, src.Format, src.Acquisition, src.Records, src.Duplicates, len(src.Rejected), src.Untimed, orOpen(src.FileName), src.FileSHA256)
	}
	b.WriteString("\nPer host:\n\n")
	for _, h := range r.HostCoverage {
		if len(h.Sources) == 0 {
			fmt.Fprintf(&b, "- %s: **no telemetry**\n", h.Host)
			continue
		}
		var parts []string
		for k, v := range h.Sources {
			parts = append(parts, fmt.Sprintf("%s=%d", k, v))
		}
		sort.Strings(parts)
		fmt.Fprintf(&b, "- %s: %s\n", h.Host, strings.Join(parts, ", "))
	}

	b.WriteString("\n## Limitations\n\n")
	for _, l := range r.Limitations {
		fmt.Fprintf(&b, "- %s\n", l)
	}

	b.WriteString("\n## Response considerations\n\nThis report contains no response actions and none were performed. Containment and remediation decisions belong to authorized responders; any disruptive change (isolation, account disabling, credential resets) needs their review.\n")
	r.handoffMarkdown(&b)

	b.WriteString("\n## Models\n\n")
	for _, m := range r.Models {
		fmt.Fprintf(&b, "- %s: %s (%s), %d calls\n", m.Agent, m.Model, m.Profile, m.Calls)
	}

	b.WriteString("\n## Journal\n\n")
	for _, j := range r.Journal {
		fmt.Fprintf(&b, "- %s %s by %s: %s %s\n", time.UnixMilli(j.CreatedAt).UTC().Format(time.RFC3339), j.Kind, j.Actor, j.Reason, strings.TrimSpace(j.From+" → "+j.To))
	}

	b.WriteString("\n## Evidence records cited\n\n")
	for _, rec := range r.Records {
		intact := "digest verified"
		if !store.RecordIntact(rec) {
			intact = "DIGEST MISMATCH"
		}
		fmt.Fprintf(&b, "### %s\n\nsource %s, %s, sha256 `%s` (%s)\n\n```\n%s\n```\n\n", rec.EvidenceID, rec.Source, rec.RawRef, rec.SHA256, intact, rec.Raw)
	}
	return b.String()
}

func writeClaim(b *strings.Builder, c Claim) {
	if c.ID == 0 {
		return
	}
	fmt.Fprintf(b, "- **C%d** [%s, %s, %s] %s", c.ID, c.Confidence, c.Source, c.Verification, c.Claim.Claim)
	if c.Address != "" {
		fmt.Fprintf(b, " — %s", c.Address)
	}
	b.WriteString("\n")
	if c.Evidence != "" {
		fmt.Fprintf(b, "  > %s\n", strings.ReplaceAll(c.Evidence, "\n", " "))
	}
	if c.Reason != "" {
		fmt.Fprintf(b, "  - not verified: %s\n", c.Reason)
	}
}

func listOr(xs []string, empty string) string {
	if len(xs) == 0 {
		return empty
	}
	return strings.Join(xs, ", ")
}

func orOpen(s string) string {
	if s == "" {
		return "open"
	}
	return s
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
