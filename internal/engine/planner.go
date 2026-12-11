package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/guard"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/store"
)

// plannerIntent is one worker-sized unit of work.
type plannerIntent struct {
	Intent    string   `json:"question"`
	Addresses []string `json:"addresses"`
	Context   string   `json:"context"`
}

// plannerPlan is the planner's structured reply.
type plannerPlan struct {
	Questions []string        `json:"open_questions"`
	Intents   []plannerIntent `json:"intents"`
	Done      bool            `json:"done"`
	Reason    string          `json:"reason"`
}

// plannerProjection renders the planner's bounded world. Everything is
// capped: the planner's value is focus, not volume. Questions are scoped to
// the objective being planned — the project's other open questions are not this
// planner's business (objective 4's question text drifted into MMIO framing
// because the projection once showed everything).
func plannerProjection(db *store.DB, ws config.Project, objectiveID int64, objectiveTitle string, round int, workerNotes []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Objective: %s (planning round %d)\n\n", objectiveTitle, round)
	if g := strings.TrimSpace(ws.Goal); g != "" {
		fmt.Fprintf(&b, "Standing goal: %s\n\n", g)
	}
	questions, _ := db.Questions(ws.ID)
	open := 0
	b.WriteString("Open questions (this objective):\n")
	for _, g := range questions {
		if objectiveID != 0 && g.ObjectiveID != objectiveID {
			continue
		}
		if g.Status == "open" {
			open++
			fmt.Fprintf(&b, "  #%d %s\n", g.ID, truncate(g.Text, 200))
		}
	}
	if open == 0 {
		b.WriteString("  (none)\n")
	}
	// What has already been asked, so a round does not spend a worker on the
	// same read twice. This is the reason the table exists.
	if intents, err := db.Intents(ws.ID, objectiveID); err == nil && len(intents) > 0 {
		b.WriteString("Intents already run (this objective):\n")
		start := len(intents) - 15
		if start < 0 {
			start = 0
		}
		for _, it := range intents[start:] {
			fmt.Fprintf(&b, "  %s [%s] %s\n", it.Status, it.Origin, truncate(it.Text, 140))
		}
	}
	coverage, _ := db.CoverageList(ws.ID)
	b.WriteString("Coverage ledger:\n")
	if len(coverage) == 0 {
		b.WriteString("  (nothing recorded; unexamined is not clean)\n")
	}
	for i, c := range coverage {
		if i >= 40 {
			fmt.Fprintf(&b, "  … (+%d more entries)\n", len(coverage)-i)
			break
		}
		fmt.Fprintf(&b, "  [%s] %s — %s\n", c.Outcome, c.Surface, truncate(c.Note, 100))
	}
	claims, _ := db.Claims(ws.ID, "")
	// Assumed claims are context, never evidence: the operator believes them
	// and cannot prove them. They are listed apart so the planner does not
	// plan a proof on one, and does not spend a worker re-deriving a negative
	// the operator already holds (U2).
	var unproven, assumed []store.Claim
	for _, f := range claims {
		if f.Assumed != "" {
			assumed = append(assumed, f)
			continue
		}
		unproven = append(unproven, f)
	}
	if len(assumed) > 0 {
		b.WriteString("Assumed, unproven (context only; do not plan a proof on these):\n")
		for _, f := range assumed {
			fmt.Fprintf(&b, "  %d %s — %s\n      reason: %s\n", f.ID, f.Assumed, truncate(f.Claim, 140), truncate(f.AssumedReason, 160))
		}
	}
	// An open conflict blocks both parties from proving. The planner should
	// plan its resolution, not around it.
	if conflicts, err := db.OpenConflicts(ws.ID); err == nil && len(conflicts) > 0 {
		b.WriteString("Open conflicts (both claims blocked from proving; resolve first):\n")
		for _, c := range conflicts {
			fmt.Fprintf(&b, "  #%d %s — claims %d and %d\n", c.ID, truncate(c.Subject, 140), c.ClaimA, c.ClaimB)
		}
	}
	b.WriteString("Recent claims:\n")
	start := len(unproven) - 30
	if start < 0 {
		start = 0
	}
	if len(unproven) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, f := range unproven[start:] {
		verified := ""
		if f.Confidence == "observed" && f.Evidence != "" && f.EvidenceKind == "" {
			verified = " (testimony: unverified selection)"
		}
		fmt.Fprintf(&b, "  %d [%s/%s] @%s %s%s\n", f.ID, f.Confidence, f.Source, f.Address, truncate(f.Claim, 140), verified)
	}
	if len(workerNotes) > 0 {
		b.WriteString("Worker outcomes this objective:\n")
		for _, n := range workerNotes {
			fmt.Fprintf(&b, "  %s\n", truncate(n, 160))
		}
	}
	return b.String()
}

// parsePlannerPlan tolerates prose or fences around the JSON, like
// parseVerdict. String-aware: brace-heavy content inside strings cannot
// break the scan.
func parsePlannerPlan(text string) (plannerPlan, error) {
	for i := strings.Index(text, "{"); i >= 0; {
		if end := scanJSON(text, i); end > 0 {
			var p plannerPlan
			if json.Unmarshal([]byte(sanitizeJSONEscapes(text[i:end+1])), &p) == nil && (len(p.Questions) > 0 || len(p.Intents) > 0 || p.Done) {
				return p, nil
			}
		}
		next := strings.Index(text[i+1:], "{")
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return plannerPlan{}, fmt.Errorf("the planner did not return a plan: %q", truncate(text, 200))
}

// runPlanner runs one planning round: a fresh-context call on the lead's
// profile, recorded as agent "planner" like the reviewer is recorded.
func (e *Engine) runPlanner(ctx context.Context, rc runCtx, app config.App, round int, workerNotes []string) (plannerPlan, error) {
	p, err := e.profileFor(app, rc.ws, rc.ws.Lead, "", inference.RolePlanner)
	if err != nil {
		return plannerPlan{}, err
	}
	base, err := e.providerFor(rc, "planner", inference.RolePlanner, p, rc.thread.ID+"-"+rc.runID+"-planner")
	if err != nil {
		return plannerPlan{}, err
	}
	prov := &guard.RecordProvider{
		Inner: base, DB: e.DB,
		Meta:       store.Call{ProjectID: rc.ws.ID, ThreadID: rc.thread.ID, RunID: rc.runID, Agent: "planner", Profile: p.Name, Model: p.Model},
		InputPrice: p.InputPrice, OutputPrice: p.OutputPrice, CacheReadPrice: p.CacheReadPrice, BudgetUSD: rc.ws.BudgetUSD,
	}
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:   []string{rc.pack.Prompts.Planner},
		Messages: []llm.Message{llm.UserText(plannerProjection(e.DB, rc.ws, rc.objectiveID, rc.objectiveTitle, round, workerNotes) + "\n/no_think")},
		// Classification, not a puzzle; same posture as the reviewer.
		MaxTokens:   max(p.MaxTokens, 8192),
		Temperature: p.Temperature,
		Thinking:    "disabled",
	})
	if err != nil {
		return plannerPlan{}, err
	}
	text := msg.Text()
	if strings.TrimSpace(text) == "" { // a reasoning model that answered only in thinking
		for _, b := range msg.Content {
			if b.Type == llm.BlockThinking {
				text += b.Thinking
			}
		}
	}
	pl, err := parsePlannerPlan(text)
	if err != nil {
		return plannerPlan{}, err
	}
	e.emit(rc, "planner", "planner_round", map[string]any{"round": round, "questions": pl.Questions, "intents": len(pl.Intents), "done": pl.Done, "reason": pl.Reason})
	return pl, nil
}

// plannerRounds bounds the plan-execute loop: each round costs a planner
// call plus its workers. Four rounds cover: survey, follow-up, gap-fill,
// final judgment.
const plannerRounds = 4

// runPlannerIntents opens the planner's new questions and runs its intents as
// parallel workers. Questions are the planner's product; the engine stamps
// the case.
func (e *Engine) runPlannerIntents(ctx context.Context, rc runCtx, app config.App, pl plannerPlan) []string {
	var notes []string
	for _, text := range pl.Questions {
		if strings.TrimSpace(text) == "" {
			continue
		}
		g := store.Question{ProjectID: rc.ws.ID, ThreadID: rc.thread.ID, ObjectiveID: rc.objectiveID, Text: strings.TrimSpace(text), Condition: rc.ws.Condition}
		if err := e.DB.AddQuestion(&g); err == nil {
			e.emit(rc, "planner", "question", g)
		}
	}
	var wg sync.WaitGroup
	mu := &sync.Mutex{}
	sem := make(chan struct{}, max(rc.ws.MaxWorkers, 1))
	for _, it := range pl.Intents {
		if strings.TrimSpace(it.Intent) == "" {
			continue
		}
		wg.Add(1)
		go func(it plannerIntent) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := e.runWorker(ctx, &dispatchDeps{rc: rc, app: app}, it.Intent, it.Addresses, it.Context, "planner")
			text := ""
			for _, b := range res.Content {
				if b.Type == llm.BlockText {
					text += b.Text
				}
			}
			mu.Lock()
			notes = append(notes, truncate(strings.TrimSpace(text), 200))
			mu.Unlock()
		}(it)
	}
	wg.Wait()
	return notes
}
