package incident

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/redrix-dev/theseus/internal/store"
	"github.com/redrix-dev/theseus/internal/telemetry"
)

// HANDOFF: the sections a responder taking over the incident reads first.
// Each is a projection of stored records; the summary is counts and states,
// never prose a model wrote, so it cannot claim more than the record holds.

// TimelineEntry is one cited evidence record placed in time, with the
// verified claims that rest on it.
type TimelineEntry struct {
	Time       string  `json:"time"`
	TimeMS     int64   `json:"time_ms"`
	EvidenceID string  `json:"evidence_id"`
	Host       string  `json:"host"`
	Category   string  `json:"category"`
	Claims     []int64 `json:"claim_ids"`
}

// Asset is a host as the record knows it.
type Asset struct {
	Host     string `json:"host"`
	InScope  bool   `json:"in_scope"`
	Affected bool   `json:"affected"` // a verified observed claim cites a record on it
	Records  int    `json:"records"`
}

// Identity is a user account named in cited evidence.
type Identity struct {
	User  string   `json:"user"`
	Hosts []string `json:"hosts"`
}

// Recommendation is an operator recommendation, never an action taken.
type Recommendation struct {
	store.Note
	State  string `json:"state"`  // always "suggested, not performed"
	Review string `json:"review"` // required review for disruptive ones
}

// Remediation is a responder-reported action and its latest evaluation.
type Remediation struct {
	store.Remediation
	Outcome   string `json:"outcome"` // latest verification outcome, or "not evaluated"
	Evaluated string `json:"evaluated_at,omitempty"`
	Statement string `json:"statement"`
}

func addHandoff(db *store.DB, r *Report) error {
	recs := map[string]store.EvRecord{}
	for _, rec := range r.Records {
		recs[rec.EvidenceID] = rec
	}
	tl := map[string]*TimelineEntry{}
	affected := map[string]bool{}
	users := map[string]map[string]bool{}
	for _, c := range r.Claims {
		if c.Confidence == "inferred" {
			r.Hypotheses = append(r.Hypotheses, c)
			continue
		}
		rec, ok := recs[c.Address]
		if !ok || !c.Verified {
			continue
		}
		if rec.Host != "" {
			affected[strings.ToLower(rec.Host)] = true
		}
		if rec.User != "" {
			if users[rec.User] == nil {
				users[rec.User] = map[string]bool{}
			}
			users[rec.User][rec.Host] = true
		}
		if rec.TimeMS == 0 {
			continue // untimed records cannot be placed; limitations say so
		}
		e := tl[rec.EvidenceID]
		if e == nil {
			e = &TimelineEntry{Time: time.UnixMilli(rec.TimeMS).UTC().Format(time.RFC3339Nano), TimeMS: rec.TimeMS, EvidenceID: rec.EvidenceID, Host: rec.Host, Category: rec.Category}
			tl[rec.EvidenceID] = e
		}
		e.Claims = append(e.Claims, c.ID)
	}
	for _, e := range tl {
		r.Timeline = append(r.Timeline, *e)
	}
	sort.Slice(r.Timeline, func(i, j int) bool {
		if r.Timeline[i].TimeMS != r.Timeline[j].TimeMS {
			return r.Timeline[i].TimeMS < r.Timeline[j].TimeMS
		}
		return r.Timeline[i].EvidenceID < r.Timeline[j].EvidenceID
	})

	seen := map[string]bool{}
	for _, h := range r.HostCoverage {
		n := 0
		for _, v := range h.Sources {
			n += v
		}
		seen[strings.ToLower(h.Host)] = true
		r.Assets = append(r.Assets, Asset{Host: h.Host, InScope: len(r.Incident.Scope.Hosts) == 0 || containsFold(r.Incident.Scope.Hosts, h.Host), Affected: affected[strings.ToLower(h.Host)], Records: n})
	}
	for h := range affected {
		if !seen[h] {
			r.Assets = append(r.Assets, Asset{Host: h, Affected: true})
		}
	}
	for u, hs := range users {
		id := Identity{User: u}
		for h := range hs {
			id.Hosts = append(id.Hosts, h)
		}
		sort.Strings(id.Hosts)
		r.Identities = append(r.Identities, id)
	}
	sort.Slice(r.Identities, func(i, j int) bool { return r.Identities[i].User < r.Identities[j].User })

	notes, err := db.Notes(r.ProjectID)
	if err != nil {
		return err
	}
	for _, n := range notes {
		if n.Kind != "recommendation" {
			r.Annotations = append(r.Annotations, n)
			continue
		}
		rec := Recommendation{Note: n, State: "suggested, not performed"}
		if n.Disruptive {
			rec.Review = "disruptive: requires review and execution by an authorized responder"
		}
		r.Recommendations = append(r.Recommendations, rec)
	}
	sort.SliceStable(r.Recommendations, func(i, j int) bool {
		pi, pj := r.Recommendations[i].Priority, r.Recommendations[j].Priority
		if pi == 0 {
			pi = 1 << 30
		}
		if pj == 0 {
			pj = 1 << 30
		}
		return pi < pj
	})
	if r.Watches, err = db.Watches(r.ProjectID); err != nil {
		return err
	}
	if r.Escalations, err = db.Escalations(r.ProjectID); err != nil {
		return err
	}
	rems, err := db.Remediations(r.ProjectID)
	if err != nil {
		return err
	}
	vers, err := db.Verifications(r.ProjectID)
	if err != nil {
		return err
	}
	for _, rm := range rems {
		out := Remediation{Remediation: rm, Outcome: "not evaluated", Statement: telemetry.VerifyStatement}
		for _, v := range vers {
			if v.RemediationID == rm.ID {
				out.Outcome, out.Evaluated = v.Outcome, time.UnixMilli(v.EvaluatedAt).UTC().Format(time.RFC3339)
			}
		}
		r.Remediations = append(r.Remediations, out)
	}
	r.Summary = summary(*r)
	return nil
}

func containsFold(xs []string, s string) bool {
	for _, x := range xs {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// summary states counts and states. It names no conclusion of its own.
func summary(r Report) []string {
	proven, open := 0, 0
	for _, q := range r.Questions {
		if q.Status == "proven" {
			proven++
		} else {
			open++
		}
	}
	verified, testimony := 0, 0
	for _, c := range r.Claims {
		switch {
		case c.Verified:
			verified++
		case c.Verification == "testimony":
			testimony++
		}
	}
	var affected, dark []string
	for _, a := range r.Assets {
		if a.Affected {
			affected = append(affected, a.Host)
		}
	}
	for _, h := range r.HostCoverage {
		if len(h.Sources) == 0 {
			dark = append(dark, h.Host)
		}
	}
	out := []string{
		fmt.Sprintf("Mode %s. %d finding(s); %d question(s) proven, %d open.", r.Incident.Mode, len(r.Findings), proven, open),
		fmt.Sprintf("%d claim(s) verify against their evidence now; %d are testimony; %d are hypotheses (inferred).", verified, testimony, len(r.Hypotheses)),
		fmt.Sprintf("Hosts with verified observed activity: %s.", listOr(affected, "none")),
	}
	if len(dark) > 0 {
		out = append(out, fmt.Sprintf("In-scope hosts with no telemetry (nothing is known about them): %s.", strings.Join(dark, ", ")))
	}
	active, outages := 0, 0
	for _, w := range r.Watches {
		if w.Status == "active" {
			active++
		}
		outages += len(w.Outage)
	}
	if len(r.Watches) > 0 {
		out = append(out, fmt.Sprintf("%d watch(es), %d active; %d escalation(s) recorded; %d critical source(s) currently unavailable.", len(r.Watches), active, len(r.Escalations), outages))
	}
	for _, rm := range r.Remediations {
		out = append(out, fmt.Sprintf("Remediation %d (%s on %s, reported by %s): %s.", rm.ID, rm.Action, strings.Join(rm.Targets, ", "), rm.PerformedBy, strings.ReplaceAll(rm.Outcome, "_", " ")))
	}
	if len(r.Recommendations) > 0 {
		out = append(out, fmt.Sprintf("%d recommendation(s), all suggested and none performed.", len(r.Recommendations)))
	}
	return out
}

func (r Report) handoffMarkdown(b *strings.Builder) {
	b.WriteString("\n## Timeline (verified cited evidence)\n\n")
	if len(r.Timeline) == 0 {
		b.WriteString("No verified claim cites a timed record.\n")
	}
	for _, e := range r.Timeline {
		fmt.Fprintf(b, "- %s %s %s (%s) — claims %v\n", e.Time, e.Host, e.EvidenceID, e.Category, e.Claims)
	}
	b.WriteString("\n## Assets and identities\n\n")
	for _, a := range r.Assets {
		state := "no verified activity"
		if a.Affected {
			state = "**verified observed activity**"
		}
		scope := "in scope"
		if !a.InScope {
			scope = "OUT OF SCOPE"
		}
		fmt.Fprintf(b, "- %s (%s, %d records): %s\n", a.Host, scope, a.Records, state)
	}
	for _, id := range r.Identities {
		fmt.Fprintf(b, "- identity %s on %s\n", id.User, strings.Join(id.Hosts, ", "))
	}
	b.WriteString("\n## Hypotheses (inferred, not observed)\n\n")
	if len(r.Hypotheses) == 0 {
		b.WriteString("None recorded.\n")
	}
	for _, c := range r.Hypotheses {
		writeClaim(b, c)
	}
	b.WriteString("\n## Recommendations\n\nEvery recommendation is a suggestion. THESEUS performed none of them.\n\n")
	if len(r.Recommendations) == 0 {
		b.WriteString("None recorded.\n")
	}
	for _, rc := range r.Recommendations {
		fmt.Fprintf(b, "- [%s] %s — %s", orDefault(rc.Category, "general"), rc.Text, rc.State)
		if rc.Review != "" {
			fmt.Fprintf(b, "; **%s**", rc.Review)
		}
		b.WriteString("\n")
	}
	if len(r.Annotations) > 0 {
		b.WriteString("\n## Annotations\n\n")
		for _, n := range r.Annotations {
			fmt.Fprintf(b, "- %s (%s): %s\n", time.UnixMilli(n.CreatedAt).UTC().Format(time.RFC3339), n.Author, n.Text)
		}
	}
	b.WriteString("\n## Monitoring\n\n")
	if len(r.Watches) == 0 {
		b.WriteString("No watch is defined: nothing is monitoring this incident.\n")
	}
	for _, w := range r.Watches {
		fmt.Fprintf(b, "- Watch %d %s (%s): %d indicator(s), critical sources %s, wakes %d/%d", w.ID, w.Name, w.Status, len(w.Indicators), listOr(w.CriticalSources, "none"), w.WakesUsed, w.MaxWakes)
		if len(w.Outage) > 0 {
			fmt.Fprintf(b, "; **unavailable: %s**", strings.Join(w.Outage, ", "))
		}
		b.WriteString("\n")
	}
	for _, e := range r.Escalations {
		fmt.Fprintf(b, "- Escalation %d (watch %d) %s %s: %s — wake %s\n", e.ID, e.WatchID, time.UnixMilli(e.CreatedAt).UTC().Format(time.RFC3339), e.Condition, strings.Join(e.Evidence, ", "), e.WakeStatus)
	}
	b.WriteString("\n## Remediation verification\n\n")
	if len(r.Remediations) == 0 {
		b.WriteString("No remediation has been reported.\n")
	}
	for _, rm := range r.Remediations {
		fmt.Fprintf(b, "- Remediation %d: %s on %s at %s, reported by %s (recorded, not performed, by THESEUS). Outcome: **%s**\n",
			rm.ID, rm.Action, strings.Join(rm.Targets, ", "), time.UnixMilli(rm.PerformedAt).UTC().Format(time.RFC3339), rm.PerformedBy, rm.Outcome)
	}
	if len(r.Remediations) > 0 {
		fmt.Fprintf(b, "\n%s\n", telemetry.VerifyStatement)
	}
}
