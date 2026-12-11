// Package kb is the shared knowledge base agents write to: questions, claims
// labelled observed or inferred, and the coverage ledger of what was
// examined.
//
// The proof rule is enforced here, in code, not in a prompt (adapted from
// ARTEX's prove_goal): a question closes only on a claim that was seen directly
// in tool output, never on a claim whose meaning comes from text the binary's
// author wrote, and — for a reproduction — only on steps whose quoted
// output was actually recorded.
package kb

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/store"
)

// Scope identifies who is writing, and which objective the work belongs to.
type Scope struct {
	ProjectID   string
	ThreadID    string
	ObjectiveID int64  // 0 = run started before objectives existed
	Agent       string // "lead", "worker-3", …
	// Condition is the project's condition at open time: the build, config
	// or deployment the questions and proofs belong to. Captured onto each
	// question; empty means the project states none.
	Condition string
}

// Notify is called after every write, so the UI can refresh.
type Notify func(kind string, v any)

// CheckProof applies the proof rule to a claim. It returns nil when the claim
// may close a question.
//
// The pack supplies which provenance can prove; the rule is code: observed,
// with a verified evidence quote, from a provenance the pack marks
// proof-capable, not assumed, carrying a verified quote from an attached
// artifact when the pack says its provenance needs one, naming its source when
// the pack says it needs one, and not party to an open conflict. ev is
// evaluated at proof time, never read from the stored label.
func CheckProof(p *pack.Pack, f store.Claim, artifacts []store.Artifact, openConflicts map[int64]store.Conflict, ev EvidenceState) error {
	if strings.ToLower(strings.TrimSpace(f.Confidence)) != "observed" {
		c := f.Confidence
		if c == "" {
			c = "none"
		}
		return fmt.Errorf("claim %d has confidence %q; a question closes only on an observed claim (seen directly in tool output)", f.ID, c)
	}
	prov, ok := p.Source(f.Source)
	if !ok {
		return fmt.Errorf("claim %d cites source %q, which this pack does not define", f.ID, f.Source)
	}
	if !prov.ProofCapable {
		if prov.ProofRefusal != "" {
			return fmt.Errorf("claim %d %s", f.ID, prov.ProofRefusal)
		}
		return fmt.Errorf("claim %d rests on %s, which cannot prove a question", f.ID, prov.ID)
	}
	// A tag is the operator saying "I believe this and cannot prove it".
	// It outranks everything else: clearing it is the operator's act.
	if f.Assumed != "" {
		return fmt.Errorf("claim %d is tagged %s; an assumed claim cannot prove a question. Clear the tag by attaching an artifact, or prove it another way", f.ID, f.Assumed)
	}
	if strings.TrimSpace(f.Evidence) == "" {
		return fmt.Errorf("claim %d has no evidence; an observed claim must quote what was seen", f.ID)
	}
	// An artifact the pack requires is an acquisition, not a token: the claim
	// must locate a verified selection inside it. A digest or a representation
	// with no comparator identifies content; it does not show what in the
	// content supports the claim.
	if prov.RequiresArtifact {
		if len(artifacts) == 0 {
			return fmt.Errorf("claim %d rests on %s, which needs an attached artifact. Attach the file and cite a selection from its stored content", f.ID, prov.ID)
		}
		if !ev.FromArtifact {
			detail := "a digest or an unsupported representation identifies content but cannot locate a selection"
			if ev.Reason != "" {
				detail = ev.Reason
			}
			return fmt.Errorf("claim %d's attached artifact does not supply a verified selection: %s. Upload the file and cite a selection from its stored content, or cite its sha256 when the claim is about the digest", f.ID, detail)
		}
	}
	// The source dimension of independence is only computable when the claim
	// says what it observed. Enforced at proof time as well as at record time:
	// a claim recorded before the rule cannot evade it.
	if prov.RequiresSource && strings.TrimSpace(f.Qualifier.SourceRef) == "" {
		return fmt.Errorf("claim %d rests on %s, which needs a source reference: name the artifact it is about (program name and hash, document id, or log id). Re-record it with source_ref; the old row stays as history", f.ID, prov.ID)
	}
	// Correspondence is constitutive of evidence. A quote that does not match a
	// recorded acquisition is testimony: retained and reviewable, never proof.
	if !ev.Verified {
		detail := "its quote was not found in recorded output or in an attached text artifact"
		if ev.Reason != "" {
			detail = ev.Reason
		}
		return fmt.Errorf("claim %d has no verified evidence selection: %s, so it is testimony and cannot prove a question", f.ID, detail)
	}
	// A conflict is not a verdict: two claims that disagree under the same
	// conditions are both blocked until the operator says how they reconcile.
	if c, ok := openConflicts[f.ID]; ok {
		return proofConflictError{claimID: f.ID, conflict: c}
	}
	return nil
}

type proofConflictError struct {
	claimID  int64
	conflict store.Conflict
}

func (e proofConflictError) Error() string {
	return fmt.Sprintf("claim %d is party to open conflict %d (%q); resolve it with kb_resolve_conflict before citing the claim", e.claimID, e.conflict.ID, e.conflict.Subject)
}

// openConflictClaims indexes the project's open conflicts by party, so
// CheckProof can refuse a blocked claim by name without querying per claim.
func openConflictClaims(db *store.DB, projectID string) map[int64]store.Conflict {
	cs, _ := db.OpenConflicts(projectID)
	m := map[int64]store.Conflict{}
	for _, c := range cs {
		m[c.ClaimA] = c
		m[c.ClaimB] = c
	}
	return m
}

// proofPolicyJSON snapshots the pack's resolved provenance flags for the
// proof record. A later pack change is a new policy for new proofs; the old
// record keeps the one it was actually judged under.
func proofPolicyJSON(p *pack.Pack) string {
	pol := store.ProofPolicy{Pack: p.ID}
	for _, s := range p.Provenance {
		pol.Provenance = append(pol.Provenance, store.ProvenancePolicy{
			ID: s.ID, ProofCapable: s.ProofCapable, RequiresArtifact: s.RequiresArtifact,
			RequiresAddress: s.RequiresAddress, RequiresSource: s.RequiresSource, RequiresRecord: s.RequiresRecord, DirectAllowed: s.DirectAllowed,
		})
	}
	b, _ := json.Marshal(pol)
	return string(b)
}

// ValidateClaim checks a claim before it is stored.
func ValidateClaim(p *pack.Pack, f store.Claim, lookup func(int64) (store.Claim, error)) error {
	// Every problem is reported at once. Reporting one at a time cost the
	// second real run two extra turns: "needs evidence", fixed, then "needs an
	// address", fixed again.
	var probs []string
	if strings.TrimSpace(f.Claim) == "" {
		probs = append(probs, "claim is required")
	}
	switch f.Confidence {
	case "observed", "inferred":
	default:
		probs = append(probs, fmt.Sprintf("confidence must be \"observed\" or \"inferred\", got %q", f.Confidence))
	}
	prov, known := p.Source(f.Source)
	if !known {
		probs = append(probs, fmt.Sprintf("source must be one of %s, got %q", strings.Join(p.SourceIDs(), ", "), f.Source))
	}
	if f.Confidence == "observed" && strings.TrimSpace(f.Evidence) == "" {
		probs = append(probs, "an observed claim needs evidence: quote the output you saw")
	}
	if f.Confidence == "observed" && known && !prov.DirectAllowed {
		probs = append(probs, fmt.Sprintf("a claim reached by %s is inferred, not observed", f.Source))
	}
	// A claim about the artifact is anchored to a locator, or it cannot be
	// found again or handed to a worker. The first real run recorded three
	// claims with no address because the field was optional.
	if known && prov.RequiresAddress && strings.TrimSpace(f.Address) == "" {
		probs = append(probs, fmt.Sprintf("address is required for a %s claim: give the locator it is about", f.Source))
	}
	// The source reference is what lets independence be computed: two claims
	// quoting one artifact are one source however different their evidence.
	// A pack that needs it says so per provenance.
	if known && prov.RequiresSource && strings.TrimSpace(f.Qualifier.SourceRef) == "" {
		probs = append(probs, fmt.Sprintf("source_ref is required for a %s claim: name the artifact it is about (program and hash, document id, or log id)", f.Source))
	}
	// An assumption is the operator's own word, so it only fits an operator
	// claim, and it is worthless without a reason. A reason with no tag is
	// refused too: it reads as a tag that was half-applied.
	switch f.Assumed {
	case "":
		if strings.TrimSpace(f.AssumedReason) != "" {
			probs = append(probs, "assumed_reason is set without an assumed tag; set assumed to assumed_true or assumed_false, or drop the reason")
		}
	case "assumed_true", "assumed_false":
		if strings.TrimSpace(f.AssumedReason) == "" {
			probs = append(probs, fmt.Sprintf("an %s claim needs a reason: say why it is believed without proof", f.Assumed))
		}
		if f.Source != "operator" {
			probs = append(probs, fmt.Sprintf("only an operator claim can be assumed; this one cites source %q", f.Source))
		}
	default:
		probs = append(probs, fmt.Sprintf("assumed must be \"assumed_true\" or \"assumed_false\", got %q", f.Assumed))
	}
	// Supersession is an explicit edge with a reason: a claim that replaces
	// another must say what changed, and the two must differ in value or
	// condition — a copy with an edge is not an update. Nothing edits the old
	// row; it stays in the record and remains citable historically.
	if len(f.Supersedes) > 0 {
		if strings.TrimSpace(f.SupersedeReason) == "" {
			probs = append(probs, "a superseding claim needs supersede_reason: say what changed (the value, condition, or evidence)")
		}
		seen := map[int64]bool{}
		for _, id := range f.Supersedes {
			if seen[id] {
				probs = append(probs, fmt.Sprintf("supersedes lists claim %d twice", id))
				continue
			}
			seen[id] = true
			if lookup == nil {
				probs = append(probs, fmt.Sprintf("supersedes claim %d cannot be checked without a claim lookup", id))
				continue
			}
			prev, err := lookup(id)
			if err != nil {
				probs = append(probs, "supersedes: "+err.Error())
				continue
			}
			sameCondition := strings.TrimSpace(prev.Qualifier.SourceRef) == strings.TrimSpace(f.Qualifier.SourceRef) &&
				strings.TrimSpace(prev.Qualifier.Environment) == strings.TrimSpace(f.Qualifier.Environment)
			if normalizeWS(prev.Claim) == normalizeWS(f.Claim) && sameCondition {
				probs = append(probs, fmt.Sprintf("claim restates claim %d: a supersession needs a different value or condition, not a copy", id))
			}
		}
	} else if strings.TrimSpace(f.SupersedeReason) != "" {
		probs = append(probs, "supersede_reason is set without supersedes; name the claims this one replaces, or drop the reason")
	}
	if len(probs) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(probs, "; "))
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// truncateRunes caps a string at n runes with an ellipsis (the engine has
// its own; the kb package needs one for the listing caps).
func truncateRunes(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

// normalizeWS collapses every whitespace run to a single space and trims,
// so a quote matches the recorded output despite line-wrap or spacing drift.
// Everything else must match exactly: verbatim means verbatim.
func normalizeWS(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// VerifyQuote reports whether quote appears (whitespace-normalized, exact
// otherwise) inside any of the thread's recorded tool outputs, and returns
// the id of the event that carried it — the receipt. The corpus is what the
// tools actually returned as recorded by the engine, so a verified quote is a
// receipt, not a transcription the model chose to show. Two quotes found in
// one result share that event id.
func VerifyQuote(corpus []store.ToolResult, quote string) (bool, int64) {
	q := normalizeWS(quote)
	if q == "" {
		return false, 0
	}
	for _, t := range corpus {
		if strings.Contains(normalizeWS(t.Text), q) {
			return true, t.EventID
		}
	}
	return false, 0
}

// EvidenceState is the result of evaluating a claim's evidence selection
// against the recorded acquisitions at proof time. It is never read from the
// stored label: a stale flag must not close a question.
type EvidenceState struct {
	Verified     bool
	FromRecorded bool
	FromArtifact bool
	FromRecord   bool // verified against the evidence record the claim's locator names
	ReceiptID    int64
	ArtifactID   int64
	Reason       string // why the evidence did not verify, when it did not
}

// checkEvidence evaluates the claim's evidence against the acquisitions this
// harness has: the recorded tool output of its thread, and the stored content
// (or digest) of any attached artifacts. Text is the comparator; a
// representation without one is not admissible as evidence.
func checkEvidence(p *pack.Pack, db *store.DB, f store.Claim, artifacts []store.Artifact) EvidenceState {
	st := EvidenceState{}
	if prov, ok := p.Source(f.Source); ok && prov.RequiresRecord {
		// The record is the only acquisition that counts: not the thread's
		// tool output (a rendering of the record), not an artifact.
		ok, reason := RecordSelection(db, f)
		st.Verified, st.FromRecord = ok, ok
		if !ok {
			st.Reason = reason
		}
		return st
	}
	if f.ThreadID != "" {
		if corpus, err := db.ToolResultTexts(f.ThreadID); err == nil {
			if ok, id := VerifyQuote(corpus, f.Evidence); ok {
				st.Verified, st.FromRecorded, st.ReceiptID = true, true, id
			}
		}
	}
	quote := normalizeWS(f.Evidence)
	for _, a := range artifacts {
		sha := strings.ToLower(strings.TrimSpace(a.SHA256))
		if a.Size == 0 {
			// A hash-only attachment verifies a digest proposition: the
			// evidence cites the digest the artifact record carries.
			if sha != "" && strings.Contains(strings.ToLower(quote), sha) {
				st.Verified, st.FromArtifact, st.ArtifactID = true, true, a.ID
			}
			continue
		}
		if !textualArtifact(a) {
			continue
		}
		b, err := db.ArtifactBytes(sha)
		if err != nil {
			continue
		}
		if strings.Contains(normalizeWS(string(b)), quote) {
			st.Verified, st.FromArtifact, st.ArtifactID = true, true, a.ID
		}
	}
	if !st.Verified {
		st.Reason = "the quote was not found in recorded output or an attached text artifact"
	}
	return st
}

// RecordSelection verifies a claim's evidence quote against the evidence
// record its locator (address) names. The record's raw bytes are re-hashed
// first: a record whose content no longer matches its stored SHA-256 verifies
// nothing, whatever it says.
func RecordSelection(db *store.DB, f store.Claim) (bool, string) {
	addr := strings.TrimSpace(f.Address)
	if addr == "" {
		return false, "the claim names no evidence record (address must be an evidence id such as ev:<source>:<n>)"
	}
	rec, err := db.EvRecord(f.ProjectID, addr)
	if err != nil {
		return false, err.Error()
	}
	if !store.RecordIntact(rec) {
		return false, fmt.Sprintf("evidence record %s no longer matches its stored SHA-256; it cannot verify anything", addr)
	}
	q := normalizeWS(f.Evidence)
	if q == "" {
		return false, "the claim has no evidence quote"
	}
	if !strings.Contains(normalizeWS(rec.Raw), q) {
		return false, fmt.Sprintf("the quote is not a selection from the raw content of %s", addr)
	}
	return true, ""
}

// textualArtifact is the representation gate: only text has a comparator, so
// only text artifacts can verify a quote. An unknown media type cannot.
func textualArtifact(a store.Artifact) bool {
	mt := strings.ToLower(a.MediaType)
	if strings.HasPrefix(mt, "text/") || strings.Contains(mt, "json") || strings.Contains(mt, "xml") {
		return true
	}
	switch strings.ToLower(filepath.Ext(a.Name)) {
	case ".txt", ".log", ".json", ".xml", ".csv", ".md", ".ps1", ".c", ".h", ".py", ".js", ".ts", ".go", ".yaml", ".yml":
		return true
	}
	return false
}

// evaluateEvidence is checkEvidence for a proof act: it applies the comparator
// at evaluation time, stamps the claim with the result, and persists it so the
// UI and reports show the acquisition that verified it. An artifact can be
// removed later, which is why proof re-evaluates rather than trusting the row.
func evaluateEvidence(p *pack.Pack, db *store.DB, f store.Claim, artifacts []store.Artifact) (store.Claim, EvidenceState) {
	st := checkEvidence(p, db, f, artifacts)
	kind, receipt := "", int64(0)
	switch {
	case st.FromRecord:
		kind = "record"
	case st.FromRecorded:
		kind, receipt = "recorded", st.ReceiptID
	case st.FromArtifact:
		kind = "artifact"
	}
	if f.EvidenceVerified != st.Verified || f.ReceiptID != receipt || f.EvidenceKind != kind {
		if err := db.SetClaimVerified(f.ProjectID, f.ID, st.Verified, receipt, kind); err == nil {
			f.EvidenceVerified, f.ReceiptID, f.EvidenceKind = st.Verified, receipt, kind
		}
	}
	return f, st
}

// Reviewer independently judges whether claims fully answer a question. It sees
// only the question, the proposed answer, the cited claims and the coverage
// ledger, never the agent's conversation, so it cannot be talked into
// agreeing.
type Reviewer func(ctx context.Context, g store.Question, answer string, claims []store.Claim, coverage []store.Coverage) (ok bool, missing string, err error)

// Tools returns the knowledge-base tools for one scope. Lead-only tools are
// included when lead is true. review may be nil (no review step).
//
// The pack supplies the vocabularies the schemas advertise and the flags the
// proof rule tests; the tools themselves, their rules and their wording are
// core.
func Tools(p *pack.Pack, db *store.DB, sc Scope, lead bool, notify Notify, review Reviewer) []tool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }
	if notify == nil {
		notify = func(string, any) {}
	}

	recordDesc := "Record one conclusion in the shared knowledge base.\n" +
		"confidence: observed = you saw it directly in tool output this session (quote it in evidence); " +
		"inferred = you concluded it from indirect signs, a single probe, naming, or reasoning. " +
		"Negative conclusions (\"not used\", \"no crypto here\") are inferred unless you exhausted the search and saw it directly.\n" +
		"source: " + p.SourceLine() + ".\n"
	if loc := p.LocatorLine(); loc != "" {
		recordDesc += "address: " + loc + ".\n"
	}
	var needSource []string
	for _, s := range p.Provenance {
		if s.RequiresSource {
			needSource = append(needSource, s.ID)
		}
	}
	if len(needSource) > 0 {
		recordDesc += "source_ref: the artifact this claim is about — program name plus its hash when you know it, or the project/import name and build. Required for " +
			strings.Join(needSource, ", ") + "; two claims under one source_ref count as one source.\n"
		recordDesc += "environment: the build, configuration or deployment it was observed in, when that matters.\n"
	}
	recordDesc += "assumed: only when the OPERATOR says they believe something they cannot prove — assumed_true or assumed_false, always with assumed_reason. An assumed claim never proves. Leave both empty otherwise.\n"
	recordDesc += "A quote that matches no recorded acquisition is testimony: retained for review, but it cannot prove a question. Operator claims need an attached artifact and a quote from its stored content.\n"
	recordDesc += "Record conclusions, not only observations: an interpretation is usually inferred; record it as inferred with the lines that suggest it."

	record := tool.Build(tool.Spec{
		Name:        "kb_record_claim",
		Description: recordDesc,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"claim":            map[string]any{"type": "string", "description": "The conclusion, one sentence."},
				"confidence":       map[string]any{"type": "string", "enum": []string{"observed", "inferred"}},
				"source":           map[string]any{"type": "string", "enum": p.SourceIDs()},
				"address":          map[string]any{"type": "string"},
				"evidence":         map[string]any{"type": "string", "description": "What you saw, quoted exactly from the recorded output or the attached text artifact. Required when observed."},
				"source_ref":       map[string]any{"type": "string", "description": "The artifact this claim is about: program name plus hash, document id, or log id. Required for code sources."},
				"environment":      map[string]any{"type": "string", "description": "The build, configuration or deployment it was observed in, when that matters."},
				"supersedes":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Ids of claims this one replaces: an update, not a disagreement (use kb_record_conflict for that). Requires supersede_reason."},
				"supersede_reason": map[string]any{"type": "string", "description": "What changed: the value, condition or evidence that made the earlier claim outdated."},
				"derived_from":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Ids of claims this one builds on."},
				"assumed":          map[string]any{"type": "string", "enum": []string{"", "assumed_true", "assumed_false"}, "description": "Only for an operator claim they believe but cannot prove."},
				"assumed_reason":   map[string]any{"type": "string", "description": "Why that belief is held without proof. Required with assumed."},
			},
			"required": []string{"claim", "confidence", "source"},
		},
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var a struct {
				Claim           string  `json:"claim"`
				Confidence      string  `json:"confidence"`
				Source          string  `json:"source"`
				Address         string  `json:"address"`
				Evidence        string  `json:"evidence"`
				SourceRef       string  `json:"source_ref"`
				Environment     string  `json:"environment"`
				Supersedes      []int64 `json:"supersedes"`
				SupersedeReason string  `json:"supersede_reason"`
				DerivedFrom     []int64 `json:"derived_from"`
				Assumed         string  `json:"assumed"`
				AssumedReason   string  `json:"assumed_reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			f := store.Claim{
				ProjectID: sc.ProjectID, ThreadID: sc.ThreadID, Agent: sc.Agent,
				Claim: strings.TrimSpace(a.Claim), Confidence: strings.ToLower(strings.TrimSpace(a.Confidence)),
				Source: strings.ToLower(strings.TrimSpace(a.Source)), Address: strings.TrimSpace(a.Address),
				Evidence: strings.TrimSpace(a.Evidence), DerivedFrom: a.DerivedFrom,
				Qualifier:  store.Qualifier{SourceRef: strings.TrimSpace(a.SourceRef), Environment: strings.TrimSpace(a.Environment)},
				Supersedes: a.Supersedes, SupersedeReason: strings.TrimSpace(a.SupersedeReason),
				Assumed: strings.ToLower(strings.TrimSpace(a.Assumed)), AssumedReason: strings.TrimSpace(a.AssumedReason),
			}
			if err := ValidateClaim(p, f, func(id int64) (store.Claim, error) { return db.Claim(sc.ProjectID, id) }); err != nil {
				return tool.Errorf("not recorded: " + err.Error()), nil
			}
			for _, id := range f.DerivedFrom {
				if _, err := db.Claim(sc.ProjectID, id); err != nil {
					return tool.Errorf("not recorded: derived_from: " + err.Error()), nil
				}
			}
			// The receipt check (ARTEX's evidence_quotes rule): an observed
			// claim's evidence must quote what a tool actually returned. The
			// quote is checked against the thread's recorded tool output and
			// the claim is labelled with the result — downgraded when it does
			// not match, never refused, because a paraphrase is still honest
			// evidence, just not a receipt.
			prov, _ := p.Source(f.Source)
			recordReason := ""
			if prov.RequiresRecord {
				// The locator must name a real record: a claim about evidence
				// that does not exist is refused, not downgraded.
				if _, err := db.EvRecord(sc.ProjectID, f.Address); err != nil {
					return tool.Errorf("not recorded: a " + f.Source + " claim's address must be the evidence id of a record an ev_ tool returned: " + err.Error()), nil
				}
				if f.Confidence == "observed" && f.Evidence != "" {
					var ok bool
					ok, recordReason = RecordSelection(db, f)
					f.EvidenceVerified = ok
					if ok {
						f.EvidenceKind = "record"
					}
				}
			} else if f.Confidence == "observed" && f.Evidence != "" && sc.ThreadID != "" {
				corpus, err := db.ToolResultTexts(sc.ThreadID)
				if err == nil {
					f.EvidenceVerified, f.ReceiptID = VerifyQuote(corpus, f.Evidence)
					if f.EvidenceVerified {
						f.EvidenceKind = "recorded"
					}
				}
			}
			if err := db.AddClaim(&f); err != nil {
				return tool.Errorf("not recorded: " + err.Error()), nil
			}
			notify("claim", f)
			if f.EvidenceVerified {
				return tool.Text(fmt.Sprintf("recorded claim %d (%s, %s, evidence verified against an identified acquisition)", f.ID, f.Confidence, f.Source)), nil
			}
			if recordReason != "" {
				return tool.Text(fmt.Sprintf("recorded claim %d (%s, %s, testimony: %s. It is stored and reviewable, but it cannot prove until its quote is an exact selection from that record's raw content)", f.ID, f.Confidence, f.Source, recordReason)), nil
			}
			if f.Confidence == "observed" && f.Evidence != "" && sc.ThreadID != "" {
				return tool.Text(fmt.Sprintf("recorded claim %d (%s, %s, testimony: the quote was not found in this thread's recorded output or an attached text artifact. It is stored and reviewable, but it cannot prove until a selection verifies; quote the acquisition exactly or attach the file)", f.ID, f.Confidence, f.Source)), nil
			}
			return tool.Text(fmt.Sprintf("recorded claim %d (%s, %s)", f.ID, f.Confidence, f.Source)), nil
		},
	})

	var noteOutcomes []string
	for _, o := range p.Outcomes {
		if o.NoteRequired {
			noteOutcomes = append(noteOutcomes, o.ID)
		}
	}
	coverDesc := "Record what you examined and how it turned out — including negative results, so a surface nobody looked at is never read as clean.\n" +
		"surface: what you examined, named so it can be found again (a locator, a name, or a range).\n" +
		"outcome: " + p.OutcomeLine() + ".\n"
	if len(noteOutcomes) > 0 {
		coverDesc += "A note is required for " + strings.Join(noteOutcomes, ", ") + ": say what you checked and why the outcome holds. An unexplained negative is worth nothing."
	}

	cover := tool.Build(tool.Spec{
		Name:        "kb_record_coverage",
		Description: coverDesc,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"surface": map[string]any{"type": "string", "description": "What was examined, named so it can be found again: a locator, a name, or a range."},
				"outcome": map[string]any{"type": "string", "enum": p.OutcomeIDs()},
				"note":    map[string]any{"type": "string", "description": "What you checked; required for " + strings.Join(noteOutcomes, ", ") + "."},
			},
			"required": []string{"surface", "outcome"},
		},
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var a struct {
				Surface string `json:"surface"`
				Outcome string `json:"outcome"`
				Note    string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			c := store.Coverage{
				ProjectID: sc.ProjectID, ThreadID: sc.ThreadID, ObjectiveID: sc.ObjectiveID, Agent: sc.Agent,
				Surface: strings.TrimSpace(a.Surface), Outcome: strings.ToLower(strings.TrimSpace(a.Outcome)),
				Note: strings.TrimSpace(a.Note),
			}
			var probs []string
			if c.Surface == "" {
				probs = append(probs, "surface is required")
			}
			if o, ok := p.Outcome(c.Outcome); !ok {
				probs = append(probs, fmt.Sprintf("outcome must be one of %s", strings.Join(p.OutcomeIDs(), ", ")))
			} else if o.NoteRequired && c.Note == "" {
				probs = append(probs, "a "+c.Outcome+" entry needs a note: say what you checked")
			}
			if len(probs) > 0 {
				return tool.Errorf("not recorded: " + strings.Join(probs, "; ")), nil
			}
			if err := db.AddCoverage(&c); err != nil {
				return tool.Errorf("not recorded: " + err.Error()), nil
			}
			notify("coverage", c)
			return tool.Text(fmt.Sprintf("recorded coverage %d: %s — %s", c.ID, c.Surface, c.Outcome)), nil
		},
	})

	list := tool.Build(tool.Spec{
		Name:        "kb_list",
		Description: "List the questions and claims already in the knowledge base. Read this before re-doing work. Filter claims by an address substring.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"address": map[string]any{"type": "string"}},
		},
		ReadOnly:    ro,
		Concurrent:  ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			var a struct {
				Address string `json:"address"`
			}
			_ = json.Unmarshal(in, &a)
			questions, err := db.Questions(sc.ProjectID)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			claims, err := db.Claims(sc.ProjectID, a.Address)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			coverage, err := db.CoverageList(sc.ProjectID)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			cases, err := db.Objectives(sc.ProjectID)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			return tool.Text(tool.Capture(tc, Render(cases, questions, claims, coverage))), nil
		},
	})

	out := []tool.CoreTool{record, list, cover}
	if !lead {
		return out
	}

	open := tool.Build(tool.Spec{
		Name:        "kb_open_question",
		Description: "Open a question: a question about the binary with a checkable answer (\"Which function derives the config decryption key?\").",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"text": map[string]any{"type": "string"}},
			"required":   []string{"text"},
		},
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var a struct {
				Text string `json:"text"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Text) == "" {
				return tool.Errorf("text is required"), nil
			}
			g := store.Question{ProjectID: sc.ProjectID, ThreadID: sc.ThreadID, ObjectiveID: sc.ObjectiveID, Text: strings.TrimSpace(a.Text), Condition: sc.Condition}
			if err := db.AddQuestion(&g); err != nil {
				return tool.Errorf(err.Error()), nil
			}
			notify("question", g)
			return tool.Text(fmt.Sprintf("opened question %d", g.ID)), nil
		},
	})

	prove := tool.Build(tool.Spec{
		Name: "kb_prove_question",
		Description: "Close a question. Give the answer in one or two sentences and the ids of the claims that establish it. " +
			"Refused unless every cited claim is observed, has a verified quote (plus a source reference or an artifact quote when the pack requires one), does not rest on binary_text, is not party to an open conflict, and an independent reviewer agrees the claims fully answer the question. " +
			"If the question asks for something to be done (\"name them\"), do it first and record that it was done.\n" +
			"repro (optional): ordered reproduction steps [{action, observed}] — action is what to run, observed is the output quoted EXACTLY as the tool printed it. " +
			"Each observed quote is verified against the thread's recorded tool output; one unmatched quote refuses the proof, so quote exactly or omit the block. " +
			"A question proven with repro steps carries machine-checked reproduction: that is what a disclosure needs.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"question_id": map[string]any{"type": "integer"},
				"claim_ids":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Every claim the answer rests on."},
				"answer":      map[string]any{"type": "string", "description": "The answer to the question, built only from the cited claims."},
				"repro": map[string]any{
					"type":        "array",
					"description": "Ordered reproduction steps. Each step's observed quote is checked against recorded tool output.",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"action":   map[string]any{"type": "string", "description": "What to do."},
							"observed": map[string]any{"type": "string", "description": "The output, quoted exactly as the tool printed it."},
						},
						"required": []string{"action", "observed"},
					},
				},
			},
			"required": []string{"question_id", "claim_ids", "answer"},
		},
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var a struct {
				QuestionID int64   `json:"question_id"`
				ClaimIDs   []int64 `json:"claim_ids"`
				ClaimID    int64   `json:"claim_id"` // older single-claim form
				Answer     string  `json:"answer"`
				Repro      []struct {
					Action   string `json:"action"`
					Observed string `json:"observed"`
				} `json:"repro"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.ClaimID != 0 && len(a.ClaimIDs) == 0 {
				a.ClaimIDs = []int64{a.ClaimID}
			}
			if len(a.ClaimIDs) == 0 || strings.TrimSpace(a.Answer) == "" {
				return tool.Errorf("kb_prove_question needs claim_ids and an answer"), nil
			}
			g, err := db.Question(sc.ProjectID, a.QuestionID)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			// A proven question may be proven again: the new proof replaces the old
			// one only after passing every check below. Run 3 hit a dead end
			// when a question closed under the old rules (one claim, no answer)
			// could not take the strong proof the lead had built.
			previous := g
			var claims []store.Claim
			evs := map[int64]EvidenceState{}
			var probs []string
			var issues []store.RefusalIssue
			blocked := openConflictClaims(db, sc.ProjectID)
			for _, id := range a.ClaimIDs {
				f, err := db.Claim(sc.ProjectID, id)
				if err != nil {
					probs = append(probs, err.Error())
					issues = append(issues, store.RefusalIssue{ClaimID: id, Message: err.Error()})
					continue
				}
				arts, _ := db.ClaimArtifacts(sc.ProjectID, f.ID)
				f, ev := evaluateEvidence(p, db, f, arts)
				evs[f.ID] = ev
				if err := CheckProof(p, f, arts, blocked, ev); err != nil {
					probs = append(probs, err.Error())
					issue := store.RefusalIssue{ClaimID: id, Message: err.Error()}
					if conflict, ok := err.(proofConflictError); ok {
						issue.ConflictID = conflict.conflict.ID
					}
					issues = append(issues, issue)
				}
				claims = append(claims, f)
			}
			if len(probs) > 0 {
				reason := fmt.Sprintf("refused: %s", strings.Join(probs, "; "))
				_ = db.SetQuestionRefusal(sc.ProjectID, g.ID, reason, store.RefusalTrace{
					Stage: "evidence", ClaimIDs: a.ClaimIDs, Issues: issues,
				})
				return tool.Errorf(fmt.Sprintf("kb_prove_question %s. Question %d stays open.", reason, g.ID)), nil
			}
			// The repro rule: every step's observed quote must appear in the
			// recorded tool output, verified in code. This one refuses rather
			// than downgrades — a reproduction is a receipt, and dropping the
			// block is always available as the downgrade.
			var repro []store.ReproStep
			if len(a.Repro) > 0 && sc.ThreadID == "" {
				return tool.Errorf(fmt.Sprintf("kb_prove_question refused: repro steps cannot be verified without a thread. Question %d stays open.", g.ID)), nil
			}
			if len(a.Repro) > 0 {
				corpus, cerr := db.ToolResultTexts(sc.ThreadID)
				if cerr != nil {
					return tool.Errorf(fmt.Sprintf("kb_prove_question refused: the recorded tool output could not be read (%v). Question %d stays open.", cerr, g.ID)), nil
				}
				for i, s := range a.Repro {
					st := store.ReproStep{Action: strings.TrimSpace(s.Action), Observed: strings.TrimSpace(s.Observed)}
					if st.Action == "" || st.Observed == "" {
						probs = append(probs, fmt.Sprintf("repro step %d needs both an action and an observed quote", i+1))
						continue
					}
					st.Verified, _ = VerifyQuote(corpus, st.Observed)
					if !st.Verified {
						probs = append(probs, fmt.Sprintf("repro step %d's observed quote was not found in this thread's recorded tool output: quote the output exactly, or omit the repro block and the question closes without machine-checked reproduction", i+1))
					}
					repro = append(repro, st)
				}
				if len(probs) > 0 {
					reason := fmt.Sprintf("refused: %s", strings.Join(probs, "; "))
					for _, problem := range probs {
						issues = append(issues, store.RefusalIssue{Message: problem})
					}
					_ = db.SetQuestionRefusal(sc.ProjectID, g.ID, reason, store.RefusalTrace{
						Stage: "recorded_steps", ClaimIDs: a.ClaimIDs, Issues: issues,
					})
					return tool.Errorf(fmt.Sprintf("kb_prove_question %s. Question %d stays open.", reason, g.ID)), nil
				}
			}
			coverage, err := db.CoverageList(sc.ProjectID)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			if review != nil {
				g.Repro = repro
				ok, missing, err := review(ctx, g, a.Answer, claims, coverage)
				if err != nil {
					return tool.Errorf(fmt.Sprintf("kb_prove_question refused: the review could not run (%v). Question %d stays open; try again.", err, g.ID)), nil
				}
				if !ok {
					reason := "refused by the reviewer: " + missing
					_ = db.SetQuestionRefusal(sc.ProjectID, g.ID, reason, store.RefusalTrace{
						Stage: "review", ClaimIDs: a.ClaimIDs, Issues: []store.RefusalIssue{{Message: missing}},
					})
					return tool.Errorf(fmt.Sprintf("kb_prove_question %s. Question %d stays open. Establish what is missing, record it, then try again.", reason, g.ID)), nil
				}
			}
			proofEvidence := make([]store.ClaimEvidence, 0, len(claims))
			for _, f := range claims {
				ev := evs[f.ID]
				proofEvidence = append(proofEvidence, store.ClaimEvidence{
					ClaimID: f.ID, Kind: f.EvidenceKind, ReceiptID: ev.ReceiptID,
					ArtifactID: ev.ArtifactID,
				})
			}
			if err := db.ProveQuestion(sc.ProjectID, g.ID, a.ClaimIDs, a.Answer, repro, proofPolicyJSON(p), proofEvidence); err != nil {
				return tool.Errorf(err.Error()), nil
			}
			g, _ = db.Question(sc.ProjectID, g.ID)
			notify("question", g)
			proofNote := fmt.Sprintf("question %d proven by claims %v", g.ID, a.ClaimIDs)
			if len(repro) > 0 {
				proofNote += fmt.Sprintf(" with %d machine-verified repro steps", len(repro))
			}
			if previous.Status == "proven" {
				return tool.Text(fmt.Sprintf("%s (replaces the earlier proof by claims %v)", proofNote, previous.ProofClaims)), nil
			}
			return tool.Text(proofNote), nil
		},
	})
	report := tool.Build(tool.Spec{
		Name: "kb_report_finding",
		Description: "Report a finding: the disclosure object a submission is written from — one security-relevant behavior, bound to the receipts that prove it.\n" +
			"Every cited claim is checked the same way kb_prove_question checks: observed, with a verified evidence quote, never binary_text. A claim whose quote matches no recorded acquisition is testimony and is refused. Repro steps are verified against recorded tool output; one unmatched quote refuses the finding.\n" +
			"The finding's summary must claim only what the cited claims establish — a reviewer refusing a question for overclaiming would refuse this too.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"title":     map[string]any{"type": "string", "description": "One line, the behavior itself: e.g. \"Signed driver exposes whitelisted raw I/O port access to user mode\"."},
				"severity":  map[string]any{"type": "string", "enum": p.Assessment.Levels, "description": strings.Join(p.Assessment.Levels, " | ") + ", justified by the cited claims."},
				"summary":   map[string]any{"type": "string", "description": "Two or three sentences: what the behavior is, who reaches it, what it enables. Only what the claims establish."},
				"claim_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "The verified claims that establish the finding."},
				"repro": map[string]any{
					"type":        "array",
					"description": "Ordered reproduction steps; each observed quote is verified against recorded tool output.",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"action":   map[string]any{"type": "string", "description": "What to do."},
							"observed": map[string]any{"type": "string", "description": "The output, quoted exactly as the tool printed it."},
						},
						"required": []string{"action", "observed"},
					},
				},
			},
			"required": []string{"title", "summary", "claim_ids"},
		},
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var a struct {
				Title      string  `json:"title"`
				Assessment string  `json:"assessment"`
				Summary    string  `json:"summary"`
				ClaimIDs   []int64 `json:"claim_ids"`
				Repro      []struct {
					Action   string `json:"action"`
					Observed string `json:"observed"`
				} `json:"repro"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Summary) == "" || len(a.ClaimIDs) == 0 {
				return tool.Errorf("kb_report_finding needs a title, a summary and at least one cited claim"), nil
			}
			sev := strings.ToLower(strings.TrimSpace(a.Assessment))
			if sev == "" {
				sev = "informational"
			}
			if !contains(p.Assessment.Levels, sev) {
				return tool.Errorf(fmt.Sprintf("severity must be one of %s", strings.Join(p.Assessment.Levels, ", "))), nil
			}
			// The receipts rule, same as kb_prove_question: every cited claim must
			// be an observed claim with evidence that is not binary_text, and
			// every repro quote must match the recorded corpus in code.
			var claims []store.Claim
			var probs []string
			blocked := openConflictClaims(db, sc.ProjectID)
			for _, id := range a.ClaimIDs {
				f, err := db.Claim(sc.ProjectID, id)
				if err != nil {
					probs = append(probs, err.Error())
					continue
				}
				arts, _ := db.ClaimArtifacts(sc.ProjectID, f.ID)
				f, ev := evaluateEvidence(p, db, f, arts)
				if err := CheckProof(p, f, arts, blocked, ev); err != nil {
					probs = append(probs, err.Error())
				}
				claims = append(claims, f)
			}
			if len(probs) > 0 {
				return tool.Errorf(fmt.Sprintf("kb_report_finding refused: %s. The finding is not recorded.", strings.Join(probs, "; "))), nil
			}
			var repro []store.ReproStep
			if len(a.Repro) > 0 && sc.ThreadID == "" {
				return tool.Errorf("kb_report_finding refused: repro steps cannot be verified without a thread."), nil
			}
			if len(a.Repro) > 0 {
				corpus, cerr := db.ToolResultTexts(sc.ThreadID)
				if cerr != nil {
					return tool.Errorf(fmt.Sprintf("kb_report_finding refused: the recorded tool output could not be read (%v).", cerr)), nil
				}
				for i, s := range a.Repro {
					st := store.ReproStep{Action: strings.TrimSpace(s.Action), Observed: strings.TrimSpace(s.Observed)}
					if st.Action == "" || st.Observed == "" {
						probs = append(probs, fmt.Sprintf("repro step %d needs both an action and an observed quote", i+1))
						continue
					}
					st.Verified, _ = VerifyQuote(corpus, st.Observed)
					if !st.Verified {
						probs = append(probs, fmt.Sprintf("repro step %d's observed quote was not found in recorded tool output", i+1))
					}
					repro = append(repro, st)
				}
				if len(probs) > 0 {
					return tool.Errorf(fmt.Sprintf("kb_report_finding refused: %s. The finding is not recorded; fix the quotes or omit the repro block.", strings.Join(probs, "; "))), nil
				}
			}
			f := store.Assertion{
				ProjectID: sc.ProjectID, ObjectiveID: sc.ObjectiveID,
				Title: strings.TrimSpace(a.Title), Assessment: sev, Status: "candidate",
				Summary: strings.TrimSpace(a.Summary), ClaimIDs: a.ClaimIDs, Repro: repro,
			}
			if err := db.AddAssertion(&f); err != nil {
				return tool.Errorf(err.Error()), nil
			}
			notify("finding", f)
			out := fmt.Sprintf("finding %d recorded (candidate, %s, %d claims", f.ID, f.Assessment, len(a.ClaimIDs))
			if len(repro) > 0 {
				out += fmt.Sprintf(", %d machine-verified repro steps", len(repro))
			}
			return tool.Text(out + ")"), nil
		},
	})
	recordConflict := tool.Build(tool.Spec{
		Name: "kb_record_conflict",
		Description: "Record two claims that assert different values for the same subject under the same conditions. " +
			"An open conflict blocks both claims from proving any question until it is resolved: it is a record for the operator, not a verdict.\n" +
			"resolution vocabulary (for kb_resolve_conflict): " + strings.Join(store.ConflictResolutions, " | ") + ".",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"subject": map[string]any{"type": "string", "description": "What the two claims disagree about, in one phrase (e.g. \"the auth check in DispatchIoctl\")."},
				"claim_a": map[string]any{"type": "integer", "description": "First claim id."},
				"claim_b": map[string]any{"type": "integer", "description": "Second claim id."},
				"reason":  map[string]any{"type": "string", "description": "Why they disagree: what each was read from or observed under."},
			},
			"required": []string{"subject", "claim_a", "claim_b"},
		},
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var a struct {
				Subject string `json:"subject"`
				ClaimA  int64  `json:"claim_a"`
				ClaimB  int64  `json:"claim_b"`
				Reason  string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			a.Subject = strings.TrimSpace(a.Subject)
			var probs []string
			if a.Subject == "" {
				probs = append(probs, "subject is required: say what the claims disagree about")
			}
			if a.ClaimA == a.ClaimB {
				probs = append(probs, "claim_a and claim_b must be different claims")
			}
			fa, errA := db.Claim(sc.ProjectID, a.ClaimA)
			fb, errB := db.Claim(sc.ProjectID, a.ClaimB)
			if errA != nil {
				probs = append(probs, errA.Error())
			}
			if errB != nil {
				probs = append(probs, errB.Error())
			}
			if errA == nil && errB == nil && normalizeWS(fa.Claim) == normalizeWS(fb.Claim) {
				probs = append(probs, "the two claims assert the same thing; a conflict needs different values")
			}
			if len(probs) > 0 {
				return tool.Errorf("not recorded: " + strings.Join(probs, "; ")), nil
			}
			c := store.Conflict{
				ProjectID: sc.ProjectID, Subject: a.Subject, ClaimA: a.ClaimA, ClaimB: a.ClaimB,
				Reason: strings.TrimSpace(a.Reason),
			}
			if err := db.AddConflict(&c); err != nil {
				return tool.Errorf("not recorded: " + err.Error()), nil
			}
			notify("conflict", c)
			return tool.Text(fmt.Sprintf("recorded conflict %d (%q, claims %d and %d): both claims are blocked from proving until it is resolved", c.ID, c.Subject, c.ClaimA, c.ClaimB)), nil
		},
	})

	resolveConflict := tool.Build(tool.Spec{
		Name: "kb_resolve_conflict",
		Description: "Resolve an open conflict. conditions_differ (both true under their own conditions) and superseded (the newer claim replaces the older) unblock both claims; " +
			"remains_open records that the disagreement is real and keeps them blocked.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"conflict_id": map[string]any{"type": "integer"},
				"resolution":  map[string]any{"type": "string", "enum": store.ConflictResolutions},
				"reason":      map[string]any{"type": "string", "description": "The evidence or decision behind the resolution; required."},
			},
			"required": []string{"conflict_id", "resolution", "reason"},
		},
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var a struct {
				ConflictID int64  `json:"conflict_id"`
				Resolution string `json:"resolution"`
				Reason     string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			a.Resolution = strings.ToLower(strings.TrimSpace(a.Resolution))
			a.Reason = strings.TrimSpace(a.Reason)
			var probs []string
			if !contains(store.ConflictResolutions, a.Resolution) {
				probs = append(probs, "resolution must be one of "+strings.Join(store.ConflictResolutions, ", "))
			}
			if a.Reason == "" {
				probs = append(probs, "a reason is required: a resolution without a reason is a guess")
			}
			if _, err := db.Conflict(sc.ProjectID, a.ConflictID); err != nil {
				probs = append(probs, err.Error())
			}
			if len(probs) > 0 {
				return tool.Errorf("not resolved: " + strings.Join(probs, "; ")), nil
			}
			if err := db.ResolveConflict(sc.ProjectID, a.ConflictID, a.Resolution, a.Reason, sc.Agent); err != nil {
				return tool.Errorf("not resolved: " + err.Error()), nil
			}
			c, _ := db.Conflict(sc.ProjectID, a.ConflictID)
			notify("conflict", c)
			if a.Resolution == "remains_open" {
				return tool.Text(fmt.Sprintf("conflict %d stays open (%q): the disagreement is real, so claims %d and %d still cannot prove", c.ID, c.Subject, c.ClaimA, c.ClaimB)), nil
			}
			return tool.Text(fmt.Sprintf("conflict %d resolved as %s: claims %d and %d may prove again", c.ID, a.Resolution, c.ClaimA, c.ClaimB)), nil
		},
	})
	return append(out, open, prove, report, recordConflict, resolveConflict)
}

// Render formats objectives with their questions, the claims and the coverage ledger
// compactly for a model.
func Render(cases []store.Objective, questions []store.Question, claims []store.Claim, coverage []store.Coverage) string {
	var b strings.Builder
	questionLine := func(g store.Question) {
		fmt.Fprintf(&b, "  #%d [%s] %s", g.ID, g.Status, g.Text)
		switch {
		case g.Status == "proven" && g.Answer == "":
			fmt.Fprintf(&b, " (proof: claims %v, UNREVIEWED: closed before answers and review existed; prove it again with kb_prove_question)", g.ProofClaims)
		case len(g.ProofClaims) > 0:
			// The full answer stays in the KB and the UI; the model-facing
			// listing carries only its head. Closed-objective answers were
			// eating the whole display window by case 5, hiding the open
			// questions behind them (the lead worked blind from address
			// filters).
			fmt.Fprintf(&b, " (proof: claims %v; answer: %s", g.ProofClaims, truncateRunes(g.Answer, 140))
			if len([]rune(g.Answer)) > 140 {
				fmt.Fprintf(&b, " … (full answer in the Knowledge tab)")
			}
			if len(g.Repro) > 0 {
				fmt.Fprintf(&b, "; repro: %d verified steps", len(g.Repro))
			}
			b.WriteString(")")
		}
		b.WriteString("\n")
	}
	if len(cases) > 0 {
		b.WriteString("Objectives (one operator request each; questions belong to the objective they were opened in):\n")
		for _, c := range cases {
			open := 0
			for _, g := range questions {
				if g.ObjectiveID == c.ID && g.Status != "proven" {
					open++
				}
			}
			status := "closed"
			if open > 0 {
				status = fmt.Sprintf("%d question(s) open", open)
			}
			fmt.Fprintf(&b, "  objective %d [%s] %s\n", c.ID, status, c.Title)
			for _, g := range questions {
				if g.ObjectiveID == c.ID {
					questionLine(g)
				}
			}
		}
	}
	var legacy []store.Question
	for _, g := range questions {
		if g.ObjectiveID == 0 {
			legacy = append(legacy, g)
		}
	}
	if len(legacy) > 0 {
		b.WriteString("Questions before objectives existed:\n")
		for _, g := range legacy {
			questionLine(g)
		}
	}
	if len(cases) == 0 && len(legacy) == 0 {
		b.WriteString("Questions:\n  (none)\n")
	}
	b.WriteString("Claims:\n")
	if len(claims) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, f := range claims {
		fmt.Fprintf(&b, "  %d [%s/%s]", f.ID, f.Confidence, f.Source)
		if f.Address != "" {
			fmt.Fprintf(&b, " @%s", f.Address)
		}
		if f.Qualifier.SourceRef != "" {
			fmt.Fprintf(&b, " src=%s", f.Qualifier.SourceRef)
		}
		if f.Confidence == "observed" && f.Evidence != "" && f.EvidenceKind == "" {
			fmt.Fprintf(&b, " TESTIMONY: no verified evidence selection (the quote was not found in recorded output or an attached text artifact)")
		}
		if f.EvidenceKind == "artifact" {
			fmt.Fprintf(&b, " (evidence verified against an attached artifact)")
		}
		if f.Assumed != "" {
			fmt.Fprintf(&b, " %s: %s", strings.ToUpper(f.Assumed), f.AssumedReason)
		}
		if len(f.Supersedes) > 0 {
			fmt.Fprintf(&b, " (supersedes %v: %s)", f.Supersedes, f.SupersedeReason)
		}
		fmt.Fprintf(&b, " %s", f.Claim)
		if len(f.DerivedFrom) > 0 {
			fmt.Fprintf(&b, " (from %v)", f.DerivedFrom)
		}
		b.WriteString("\n")
	}
	b.WriteString("Coverage:\n")
	if len(coverage) == 0 {
		b.WriteString("  (nothing recorded yet: a surface with no entry has not been examined)\n")
	} else {
		gaps := 0
		for _, c := range coverage {
			fmt.Fprintf(&b, "  %d [%s] %s", c.ID, c.Outcome, c.Surface)
			if c.Note != "" {
				fmt.Fprintf(&b, " — %s", c.Note)
			}
			b.WriteString("\n")
			if c.Outcome == "needs_follow_up" {
				gaps++
			}
		}
		if gaps > 0 {
			fmt.Fprintf(&b, "  (%d needs_follow_up entries open)\n", gaps)
		}
	}
	return b.String()
}
