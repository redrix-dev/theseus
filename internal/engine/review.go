package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/llm"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/guard"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/kb"
	"github.com/redrix-dev/theseus/internal/store"
)

// reviewSystem is the reviewer's whole world: no tools, no conversation.
// Adapted from ARTEX's adversarial gate on findings.
const reviewSystem = `You review whether recorded evidence answers a question about a binary under reverse engineering.
You see only: the question, a proposed answer, the claims cited for it (each with its evidence, what a tool showed, and whether the harness verified that quote against an identified acquisition), any reproduction steps, and the coverage ledger of what was examined.

Step 1. Split the question into every separate thing it asks for. "What does X call, what does each do, name them" is three parts: which functions X calls; what each does; that each was named. A part that asks for an action (name, rename, comment) is only established by a claim showing the action was done.
Step 2. For each part, list the ids of the cited claims that establish it. Use an empty list when no cited claim establishes it. A claim about something else does not count.
Step 3. Note anything the proposed answer claims that no cited claim establishes.
Step 4. If the question's scope covers things the coverage ledger shows were never examined, say so in "coverage": a question that asks about a set of functions is not fully answered when the ledger and claims show only part of the set was ever looked at. Leave "coverage" empty when every part is covered or the question names one specific thing.

Reply with only a JSON object, no prose:
{"parts": [{"part": "...", "claims": [ids]}], "unsupported": "claims in the answer no claim supports, or empty", "coverage": "scope the ledger shows was never examined, or empty"}`

func reviewPrompt(g store.Question, answer string, claims []store.Claim, coverage []store.Coverage) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Question: %s\n\nProposed answer: %s\n\nCited claims:\n", g.Text, answer)
	for _, f := range claims {
		verified := "NOT verified against an identified acquisition"
		if f.EvidenceVerified {
			verified = "verified against an identified acquisition"
		}
		fmt.Fprintf(&b, "- claim %d [%s/%s] @%s", f.ID, f.Confidence, f.Source, f.Address)
		if f.Qualifier.SourceRef != "" {
			fmt.Fprintf(&b, " src=%s", f.Qualifier.SourceRef)
		}
		if f.Qualifier.Environment != "" {
			fmt.Fprintf(&b, " env=%s", f.Qualifier.Environment)
		}
		fmt.Fprintf(&b, " (%s): %s\n  evidence (%s): %s\n", verified, f.Claim, verified, f.Evidence)
	}
	if len(g.Repro) > 0 {
		b.WriteString("\nReproduction steps:\n")
		for i, s := range g.Repro {
			fmt.Fprintf(&b, "%d. action: %s\n   observed (%s): %s\n", i+1, s.Action, reproWord(s.Verified), s.Observed)
		}
	}
	b.WriteString("\nCoverage ledger (what was examined; a surface with no entry was not examined):\n")
	if len(coverage) == 0 {
		b.WriteString("  (nothing recorded)\n")
	}
	for _, c := range coverage {
		fmt.Fprintf(&b, "  [%s] %s", c.Outcome, c.Surface)
		if c.Note != "" {
			fmt.Fprintf(&b, " — %s", c.Note)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func reproWord(v bool) string {
	if v {
		return "verified"
	}
	return "NOT verified"
}

// verdict is the reviewer's structured reply.
type verdict struct {
	Parts []struct {
		Part   string  `json:"part"`
		Claims factIDs `json:"claims"`
	} `json:"parts"`
	Unsupported string `json:"unsupported"`
	Coverage    string `json:"coverage"`
}

// factIDs accepts ids as numbers or as strings ("5", "claim 5"): a 9B
// reviewer wrote ["5","6"] and the verdict was thrown away over it.
type factIDs []int64

func (f *factIDs) UnmarshalJSON(b []byte) error {
	var raw []any
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	for _, v := range raw {
		switch x := v.(type) {
		case float64:
			*f = append(*f, int64(x))
		case string:
			digits := strings.TrimFunc(x, func(r rune) bool { return r < '0' || r > '9' })
			if n, err := strconv.ParseInt(digits, 10, 64); err == nil {
				*f = append(*f, n)
			}
		}
	}
	return nil
}

// judge decides from the reviewer's breakdown, in code: every part must cite
// at least one of the claims actually offered, and the answer must make no
// unsupported claim. The model only does the decomposition; it does not get
// to say "yes" on its own. (A 9B reviewer asked for a plain yes/no approved a
// "name them" question where nothing had been named.)
func judge(v verdict, offered []store.Claim) (bool, string) {
	have := map[int64]bool{}
	for _, f := range offered {
		have[f.ID] = true
	}
	var missing []string
	for _, p := range v.Parts {
		ok := false
		for _, id := range p.Claims {
			if have[id] {
				ok = true
			}
		}
		if !ok {
			missing = append(missing, "no claim establishes: "+p.Part)
		}
	}
	if u := strings.TrimSpace(v.Unsupported); u != "" && !strings.EqualFold(u, "none") {
		missing = append(missing, "the answer claims what no claim supports: "+u)
	}
	if c := strings.TrimSpace(v.Coverage); c != "" && !strings.EqualFold(c, "none") {
		missing = append(missing, "coverage: "+c)
	}
	if len(v.Parts) == 0 {
		missing = append(missing, "the reviewer listed no parts")
	}
	return len(missing) == 0, strings.Join(missing, "; ")
}

// parseVerdict reads the reviewer's JSON, tolerating prose or a code fence
// around it. String-aware (scanJSON): the missing-text can quote braces.
// Anything unreadable is an error, which refuses the proof.
func parseVerdict(text string) (verdict, error) {
	for i := strings.Index(text, "{"); i >= 0; {
		if end := scanJSON(text, i); end > 0 {
			var probe map[string]json.RawMessage
			if json.Unmarshal([]byte(sanitizeJSONEscapes(text[i:end+1])), &probe) == nil && probe["parts"] != nil {
				var v verdict
				if json.Unmarshal([]byte(sanitizeJSONEscapes(text[i:end+1])), &v) == nil {
					return v, nil
				}
			}
		}
		next := strings.Index(text[i+1:], "{")
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return verdict{}, fmt.Errorf("the reviewer did not return a verdict: %q", truncate(text, 200))
}

// reviewer builds the proof reviewer for a run, or nil when review is off.
// It runs on the lead's profile and its call
// is recorded like any other, as agent "reviewer".
func (e *Engine) reviewer(rc runCtx, app config.App) kb.Reviewer {
	if !rc.ws.Review() {
		return nil
	}
	return func(ctx context.Context, g store.Question, answer string, claims []store.Claim, coverage []store.Coverage) (bool, string, error) {
		// The lead's model: usually the strongest. Independence comes from the
		// fresh context, not a different model, and a 9B worker model proved too
		// lenient (TestReviewerLive).
		p, err := e.profileFor(app, rc.ws, rc.ws.Lead, "", inference.RoleReviewer)
		if err != nil {
			return false, "", err
		}
		base, err := e.providerFor(rc, "reviewer", inference.RoleReviewer, p, rc.thread.ID+"-"+rc.runID+"-review")
		if err != nil {
			return false, "", err
		}
		prov := &guard.RecordProvider{
			Inner: base, DB: e.DB,
			Meta:       store.Call{ProjectID: rc.ws.ID, ThreadID: rc.thread.ID, RunID: rc.runID, Agent: "reviewer", Profile: p.Name, Model: p.Model},
			InputPrice: p.InputPrice, OutputPrice: p.OutputPrice, CacheReadPrice: p.CacheReadPrice, BudgetUSD: rc.ws.BudgetUSD,
		}
		// The review is a classification, not a puzzle: ask for no thinking
		// (the API field, and Qwen's /no_think switch, which other models
		// ignore). A local Qwen3.5 still wrote a long "Thinking Process" into
		// the reply, so leave room for it before the JSON.
		system := reviewSystem
		if rc.pack.Prompts.Reviewer != "" {
			system = rc.pack.Prompts.Reviewer
		}
		msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
			System:      []string{system},
			Messages:    []llm.Message{llm.UserText(reviewPrompt(g, answer, claims, coverage) + "\n/no_think")},
			MaxTokens:   max(p.MaxTokens, 8192),
			Temperature: p.Temperature,
			Thinking:    "disabled",
		})
		if err != nil {
			return false, "", err
		}
		text := msg.Text()
		if strings.TrimSpace(text) == "" { // a reasoning model that answered only in its thinking
			for _, b := range msg.Content {
				if b.Type == llm.BlockThinking {
					text += b.Thinking
				}
			}
		}
		v, err := parseVerdict(text)
		if err != nil {
			return false, "", err
		}
		ok, missing := judge(v, claims)
		e.emit(rc, "reviewer", "review", map[string]any{"question_id": g.ID, "answers": ok, "missing": missing, "parts": v.Parts})
		return ok, missing, nil
	}
}
