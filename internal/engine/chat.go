package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/guard"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/kb"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/store"
)

// The chat lane: dynamic and execution threads. No planner, no workers, no
// autonomous loop — the operator sends a message, one agent works it with a
// FIXED tool assembly, and the run ends. The operator steers every turn with
// the composer and the Stop button (armed by opening the thread at all).
//
// Loose medium, hard artifact: the chat can wander, but only
// receipt-verified claims and linted plans touch the record.

// chatTools is the fixed assembly: the KB trio plus run_step, plus
// plan_emit when the thread carries a plan. Never the project allowlist,
// never dispatch_worker, never MCP: a chat thread's tools are exactly this.
func (e *Engine) chatTools(rc runCtx) []tool.CoreTool {
	sc := kb.Scope{ProjectID: rc.ws.ID, ThreadID: rc.thread.ID, Agent: "lead"}
	notify := func(kind string, v any) { e.emit(rc, "lead", kind, v) }
	// lead=false returns exactly the trio: kb_record_claim, kb_list,
	// kb_record_coverage (questions, proofs and findings stay the static lane's
	// machinery).
	out := kb.Tools(rc.pack, e.DB, sc, false, notify, nil)
	out = append(out, e.runStepTool(rc))
	if rc.planID > 0 {
		out = append(out, e.planEmitTool(rc))
	}
	return out
}

// runStepTool runs one probe script on the operator's machine. The result
// lands as a tool_result event on THIS thread (runAgent records every tool
// result), so a dynamic claim quoting it machine-verifies through the
// existing receipts path, unchanged. On an execution thread every probe is
// also mirrored into the plan's run records: the run log holds every probe,
// from the courier and from the chat.
func (e *Engine) runStepTool(rc runCtx) tool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	return tool.Build(tool.Spec{
		Name: "run_step",
		Description: "Run ONE probe script on the operator's machine and capture its exact output. " +
			"The output is recorded verbatim as a receipt: a claim whose evidence quotes it exactly machine-verifies. " +
			"tool: powershell | cmd | python | sh. The script runs as a file through that interpreter, so quotes and here-strings survive intact. " +
			"One probe per claim; a probe that hangs is killed at 180s. Only probe inside the standing scope.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"description": map[string]any{"type": "string", "description": "What this probe settles, one line."},
				"tool":        map[string]any{"type": "string", "enum": []string{"powershell", "cmd", "python", "sh"}},
				"script":      map[string]any{"type": "string", "description": "The exact script text to run."},
			},
			"required": []string{"description", "tool", "script"},
		},
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			// Second layer: Send already refuses this lane for such a pack,
			// but the shell refuses on its own too, so no other path to
			// this tool can reach a shell under a read-only pack.
			if rc.pack == nil || rc.pack.ReadOnly || !rc.pack.AllowsLane(rc.lane) {
				return tool.Errorf("run_step is not available: this project's pack does not permit execution"), nil
			}
			var a struct {
				Description string `json:"description"`
				Tool        string `json:"tool"`
				Script      string `json:"script"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			a.Tool = strings.ToLower(strings.TrimSpace(a.Tool))
			if strings.TrimSpace(a.Script) == "" {
				return tool.Errorf("script is required"), nil
			}
			if _, ok := stepExts[a.Tool]; !ok {
				return tool.Errorf("tool must be one of powershell, cmd, python, sh"), nil
			}
			run := e.plans.stepRun
			if run == nil {
				run = defaultStepRunner
			}
			began := time.Now()
			output, code := run(a.Tool, a.Script)
			dur := time.Since(began).Milliseconds()
			if rc.planID > 0 {
				prior, _ := e.DB.PlanRuns(rc.planID)
				rec := store.PlanRun{
					ProjectID: rc.ws.ID, PlanID: rc.planID,
					StepIndex: len(prior), Description: strings.TrimSpace(a.Description),
					Script: a.Script, ScriptRun: a.Script, Output: output,
					ExitCode: code, DurationMS: dur, Origin: "thread",
				}
				if err := e.DB.AddPlanRun(&rec); err != nil {
					return tool.Errorf("probe ran but the run record failed: " + err.Error()), nil
				}
			}
			e.emit(rc, "lead", "plan_step", map[string]any{
				"plan_id": rc.planID, "origin": "thread",
				"description": strings.TrimSpace(a.Description), "tool": a.Tool,
				"exit_code": code, "duration_ms": dur,
				"output_head": truncateForEvent(output[:min(len(output), 200)]),
			})
			verdict := "exit 0"
			if code != 0 {
				verdict = fmt.Sprintf("exit %d", code)
			}
			return tool.Text(fmt.Sprintf("probe ran (%s, %dms):\n%s", verdict, dur, output)), nil
		},
	})
}

// planEmitTool amends the thread's plan: rewrites, inserts and deletes
// PENDING steps freely; every executed courier step is immutable history
// and the store refuses changing it. Each amendment snapshots the prior
// steps with the reason — the pivot lands in the record, not in chat.
func (e *Engine) planEmitTool(rc runCtx) tool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	stepSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"description": map[string]any{"type": "string"},
			"script":      map[string]any{"type": "string"},
			"tool":        map[string]any{"type": "string", "enum": []string{"powershell", "cmd", "python", "sh", "browser", "manual"}},
			"expected":    map[string]any{"type": "string"},
			"promotes":    map[string]any{"type": "string"},
		},
		"required": []string{"description", "script", "tool"},
	}
	return tool.Build(tool.Spec{
		Name: "plan_emit",
		Description: "Amend this thread's plan: pass the FULL new step array. Executed steps are immutable history — " +
			"keep them unchanged and in order (remove, rewrite or reorder-before one and the amendment is refused). " +
			"The pending tail is yours: rewrite, insert, delete freely. Every amendment snapshots the prior plan with your reason, " +
			"so the pivot is explained in the report, never deleted.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"reason": map[string]any{"type": "string", "description": "Why the work pivoted — this goes in the report."},
				"steps":  map[string]any{"type": "array", "items": stepSchema},
			},
			"required": []string{"reason", "steps"},
		},
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var a struct {
				Reason string                `json:"reason"`
				Steps  []store.ProcedureStep `json:"steps"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Reason) == "" || len(a.Steps) == 0 {
				return tool.Errorf("plan_emit needs a reason and the full new step array"), nil
			}
			for i, s := range a.Steps {
				if strings.TrimSpace(s.Script) == "" || strings.TrimSpace(s.Description) == "" {
					return tool.Errorf(fmt.Sprintf("step %d needs a description and a script", i+1)), nil
				}
			}
			if err := e.DB.AmendProcedure(rc.ws.ID, rc.planID, a.Steps, strings.TrimSpace(a.Reason)); err != nil {
				return tool.Errorf("amendment refused: " + err.Error()), nil
			}
			p, err := e.DB.Procedure(rc.ws.ID, rc.planID)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			e.emit(rc, "lead", "notice", map[string]string{"text": fmt.Sprintf(
				"plan %d amended (%d steps now): %s", p.ID, len(p.Steps), strings.TrimSpace(a.Reason))})
			return tool.Text(fmt.Sprintf("plan %d amended; %d steps now on the pending plan. The prior shape and your reason are on the revision chain.", p.ID, len(p.Steps))), nil
		},
	})
}

// chatSystemPrompt is a chat thread's whole world: the role prompt, the
// methodology, the project context, the standing scope verbatim (the
// constitution), and — for an execution thread — the finding and the
// approved plan it works.
func (e *Engine) chatSystemPrompt(rc runCtx, role config.Role) []string {
	var ctxb strings.Builder
	ctxb.WriteString("## Project\n")
	if g := strings.TrimSpace(rc.ws.Goal); g != "" {
		fmt.Fprintf(&ctxb, "- Standing goal: %s\n", g)
	}
	if rc.ws.ProjectDir != "" {
		fmt.Fprintf(&ctxb, "- Project folder: %s\n", rc.ws.ProjectDir)
	}
	questions, _ := e.DB.Questions(rc.ws.ID)
	claims, _ := e.DB.Claims(rc.ws.ID, "")
	open := 0
	for _, g := range questions {
		if g.Status == "open" {
			open++
		}
	}
	fmt.Fprintf(&ctxb, "- Knowledge base: %d questions (%d open), %d claims. Read it with kb_list.\n", len(questions), open, len(claims))

	scope := rc.ws.DynamicScope
	if strings.TrimSpace(scope) == "" {
		scope = rc.pack.Authorization
	}

	parts := []string{strings.TrimSpace(role.Prompt), rc.pack.Methodology, ctxb.String(),
		"## Standing scope (the operator's authorization, verbatim — stay inside it)\n" + scope}

	if rc.planID > 0 {
		if seed := e.executionSeed(rc); seed != "" {
			parts = append(parts, seed)
		}
	}
	return parts
}

// executionSeed binds an execution thread to its finding and its approved
// plan: the working contract, in the system prompt, every turn.
func (e *Engine) executionSeed(rc runCtx) string {
	p, err := e.DB.Procedure(rc.ws.ID, rc.planID)
	if err != nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## This thread: execution of plan %d\n", p.ID)
	if f, err := e.DB.Assertion(rc.ws.ID, p.AssertionID); err == nil {
		fmt.Fprintf(&b, "Finding #%d [%s/%s]: %s\n%s\n", f.ID, f.Assessment, f.Status, f.Title, f.Summary)
		if len(f.ClaimIDs) > 0 {
			fmt.Fprintf(&b, "Static claims behind it: %v (read kb_list for their detail).\n", f.ClaimIDs)
		}
	}
	fmt.Fprintf(&b, "\nThe approved plan (status %s) is the working contract:\n", p.Status)
	fmt.Fprintf(&b, "- Validate its hypotheses by RUNNING the steps with run_step — verbatim, in order, one at a time, and read the output before the next.\n")
	fmt.Fprintf(&b, "- Record what each probe established with kb_record_claim (source dynamic, evidence = the probe output quoted EXACTLY).\n")
	fmt.Fprintf(&b, "- The work pivots with plan_emit: keep executed steps unchanged, rewrite the pending tail, and say why. The operator approved the shape; your amendments are on the record.\n")
	if p.NoGo != "" {
		fmt.Fprintf(&b, "- NO-GO (honored absolutely): %s\n", p.NoGo)
	}
	for i, s := range p.Steps {
		fmt.Fprintf(&b, "\nStep %d — %s [%s]\n%s\n", i+1, s.Description, s.Tool, s.Script)
		if s.Expected != "" {
			fmt.Fprintf(&b, "expected: %s\n", s.Expected)
		}
	}
	return strings.TrimSpace(b.String())
}

// runChat is one operator message on a dynamic/execution thread: one agent,
// fixed tools, the operator's text as the prompt. The transcript persists on
// the thread, so the chat keeps its history across messages.
func (e *Engine) runChat(ctx context.Context, cancel context.CancelCauseFunc, rc runCtx, app config.App, text string) {
	started := time.Now()
	e.emit(rc, "lead", "run_start", map[string]string{"run_id": rc.runID})
	role := rc.ws.DynamicRole
	if strings.TrimSpace(role.Prompt) == "" {
		role.Prompt = rc.pack.Prompts.Dynamic
	}
	if role.MaxTurns <= 0 {
		role.MaxTurns = 30
	}
	p, err := e.profileFor(app, rc.ws, role, rc.ws.Lead.Profile, inference.RoleChat)
	if err != nil {
		e.emit(rc, "lead", "run_end", map[string]any{"reason": "config_error", "error": err.Error()})
		return
	}
	e.warnWindow(rc, "lead", p)
	tools := e.chatTools(rc)
	br := &guard.Breaker{Limit: rc.ws.FailLimit(), Cancel: cancel}
	_, term := e.runAgent(ctx, rc, agentSpec{
		label: "lead", infRole: inference.RoleChat, role: role, profile: p, lead: true,
		tools: tools, breaker: br, session: rc.thread.ID,
		sys: e.chatSystemPrompt(rc, role),
	}, text)
	reason, errText := reasonOf(ctx, term)
	cost, _ := e.DB.RunCost(rc.runID)
	_ = e.DB.TouchThread(rc.thread.ID, "", "")
	e.emit(rc, "lead", "run_end", map[string]any{
		"reason": reason, "error": errText, "turns": term.Turns, "usage": term.Usage,
		"cost_usd": cost, "seconds": time.Since(started).Seconds(),
	})
}

// OpenExecutionThread creates the third door: an execution thread seeded
// from a finding and its newest executable plan (approved, executing or
// completed — a draft was never approved, a refusal or abort is final).
func (e *Engine) OpenExecutionThread(ws config.Project, findingID int64) (store.Thread, error) {
	if err := e.RequireLane(ws, pack.LaneExecution); err != nil {
		return store.Thread{}, err
	}
	f, err := e.DB.Assertion(ws.ID, findingID)
	if err != nil {
		return store.Thread{}, err
	}
	plans, err := e.DB.Procedures(ws.ID)
	if err != nil {
		return store.Thread{}, err
	}
	planID := int64(0)
	for _, p := range plans {
		if p.AssertionID != findingID {
			continue
		}
		switch p.Status {
		case "approved", "executing", "completed":
			planID = p.ID // Plans list is newest first; take the newest viable one
		}
		if planID != 0 {
			break
		}
	}
	if planID == 0 {
		return store.Thread{}, fmt.Errorf(
			"finding %d has no executable plan: draft one and approve it first (a draft was never signed; refused and aborted plans are final)", findingID)
	}
	t := store.Thread{
		ID: config.NewID(), ProjectID: ws.ID,
		Title: truncate("Execute: "+f.Title, 60),
		Kind:  "execution", PlanID: planID,
	}
	if err := e.DB.CreateThread(t); err != nil {
		return store.Thread{}, err
	}
	return e.DB.Thread(t.ID)
}
