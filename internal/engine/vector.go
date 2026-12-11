package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/llm"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/guard"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/store"
)

// vectorProjection renders the planner's bounded world: the finding, its
// receipts with verified state, and the scope the plan must echo.
func vectorProjection(db *store.DB, ws config.Project, p *pack.Pack, f store.Assertion) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "## Finding %d [%s/%s] %s\n\n%s\n\n", f.ID, f.Assessment, f.Status, f.Title, f.Summary)
	scope := ws.DynamicScope
	if scope == "" {
		scope = p.Authorization
	}
	fmt.Fprintf(&b, "## Standing scope (the plan must stay inside this, verbatim)\n\n%s\n\n", scope)
	// Refusals the proof path recorded: what a reviewer said was missing.
	// Read from the questions, not forwarded by hand (U3).
	if refusals, err := db.OpenRefusals(ws.ID, f.ObjectiveID); err == nil && len(refusals) > 0 {
		b.WriteString("## Refused proofs in this objective (what was missing)\n\n")
		for _, q := range refusals {
			fmt.Fprintf(&b, "- #%d %s\n  %s\n", q.ID, truncateRunesKB(q.Text, 160), truncateRunesKB(q.LastRefusal, 240))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Cited claims\n\n")
	for _, id := range f.ClaimIDs {
		claim, err := db.Claim(ws.ID, id)
		if err != nil {
			fmt.Fprintf(&b, "- claim %d: %s\n", id, err)
			continue
		}
		verified := ""
		if claim.Confidence == "observed" && claim.Evidence != "" && claim.EvidenceKind == "" {
			verified = " (testimony: unverified selection)"
		}
		fmt.Fprintf(&b, "- %d [%s/%s] @%s%s: %s\n", claim.ID, claim.Confidence, claim.Source, claim.Address, verified, claim.Claim)
		if claim.Evidence != "" {
			fmt.Fprintf(&b, "  evidence: %s\n", truncateRunesKB(claim.Evidence, 200))
		}
	}
	if len(f.Repro) > 0 {
		b.WriteString("\n## Recorded repro steps\n\n")
		for i, s := range f.Repro {
			fmt.Fprintf(&b, "%d. %s (verified=%v)\n", i+1, s.Action, s.Verified)
		}
	}
	return b.String(), nil
}

func truncateRunesKB(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

// draftPlan is the vector planner's structured reply.
type draftPlan struct {
	Title      string                `json:"title"`
	Hypotheses []store.Hypothesis    `json:"hypotheses"`
	Steps      []store.ProcedureStep `json:"steps"`
	NoGo       string                `json:"no_go"`
}

// parseDraftPlan tolerates prose or fences around the JSON, like the
// other fresh-context roles' parsers. String-aware: scripts full of
// braces parse fine, and a truncated reply says so plainly.
func parseDraftPlan(text string) (draftPlan, error) {
	for i := strings.Index(text, "{"); i >= 0; {
		if end := scanJSON(text, i); end > 0 {
			var p draftPlan
			if json.Unmarshal([]byte(sanitizeJSONEscapes(text[i:end+1])), &p) == nil && (len(p.Steps) > 0 || len(p.Hypotheses) > 0) {
				return p, nil
			}
		}
		next := strings.Index(text[i+1:], "{")
		if next < 0 {
			break
		}
		i += 1 + next
	}
	if unbalancedJSONAt(text) {
		return draftPlan{}, fmt.Errorf("the plan JSON never closes - the reply was likely truncated at the output cap; the drafting budget rises with this fix, and leaner scripts help too")
	}
	return draftPlan{}, fmt.Errorf("the vector planner did not return a plan: %q", truncate(text, 200))
}

// DraftFindingPlan is the API entry: drafts a dynamic-validation plan for
// a finding on the project's lead profile. Stored as DRAFT; nothing
// executes.
func (e *Engine) DraftProcedure(ctx context.Context, ws config.Project, findingID int64) (store.Procedure, error) {
	// A procedure exists to be executed: a pack without the execution lane
	// gets no drafts either.
	if err := e.RequireLane(ws, pack.LaneExecution); err != nil {
		return store.Procedure{}, err
	}
	p, err := e.packFor(ws, pack.LaneDynamic)
	if err != nil {
		return store.Procedure{}, err
	}
	rc := runCtx{ws: ws, runID: "vector-plan-" + config.NewID(), pack: p, lane: pack.LaneDynamic}
	return e.RunVectorPlanner(ctx, rc, e.Cfg.Get(), findingID)
}

// RunVectorPlanner drafts a dynamic-validation plan for a finding: a
// fresh-context call on the lead's profile, recorded as agent
// "vector-planner". The draft is stored for operator approval; nothing
// here can execute anything.
func (e *Engine) RunVectorPlanner(ctx context.Context, rc runCtx, app config.App, findingID int64) (store.Procedure, error) {
	f, err := e.DB.Assertion(rc.ws.ID, findingID)
	if err != nil {
		return store.Procedure{}, err
	}
	proj, err := vectorProjection(e.DB, rc.ws, rc.pack, f)
	if err != nil {
		return store.Procedure{}, err
	}
	p, err := e.profileFor(app, rc.ws, rc.ws.Lead, "", inference.RoleVector)
	if err != nil {
		return store.Procedure{}, err
	}
	base, err := e.providerFor(rc, "vector-planner", inference.RoleVector, p, "vector-planner-"+rc.ws.ID)
	if err != nil {
		return store.Procedure{}, err
	}
	prov := &guard.RecordProvider{
		Inner: base, DB: e.DB,
		Meta:       store.Call{ProjectID: rc.ws.ID, ThreadID: rc.thread.ID, RunID: rc.runID, Agent: "vector-planner", Profile: p.Name, Model: p.Model},
		InputPrice: p.InputPrice, OutputPrice: p.OutputPrice, CacheReadPrice: p.CacheReadPrice, BudgetUSD: rc.ws.BudgetUSD,
	}
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:   []string{rc.pack.Prompts.Vector},
		Messages: []llm.Message{llm.UserText(proj + "\n/no_think")},
		// Plan drafting is design, not classification — the drafting budget
		// must hold full scripts (the first live draft truncated at 8,192
		// tokens mid-plan and the parser refused it, correctly).
		MaxTokens:   max(p.MaxTokens, 16384),
		Temperature: p.Temperature,
		Thinking:    "disabled",
	})
	if err != nil {
		return store.Procedure{}, err
	}
	text := msg.Text()
	if strings.TrimSpace(text) == "" {
		for _, blk := range msg.Content {
			if blk.Type == llm.BlockThinking {
				text += blk.Thinking
			}
		}
	}
	draft, err := parseDraftPlan(text)
	if err != nil {
		return store.Procedure{}, err
	}
	scope := rc.ws.DynamicScope
	if scope == "" {
		scope = rc.pack.Authorization
	}
	plan := store.Procedure{
		ProjectID: rc.ws.ID, ObjectiveID: f.ObjectiveID, AssertionID: f.ID,
		Title: draft.Title, Scope: scope, Hypotheses: draft.Hypotheses,
		Steps: draft.Steps, NoGo: draft.NoGo, Status: "draft",
	}
	if err := e.DB.AddProcedure(&plan); err != nil {
		return store.Procedure{}, err
	}
	e.emit(rc, "vector-planner", "plan_draft", map[string]any{"id": plan.ID, "finding_id": plan.AssertionID, "title": plan.Title, "steps": len(plan.Steps), "hypotheses": len(plan.Hypotheses)})
	return plan, nil
}
