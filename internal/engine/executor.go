package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"os/exec"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/store"
)

// planStepTimeout bounds one approved step. A probe that hangs is a probe
// that gets killed, recorded, and paused for the operator's decision.
const planStepTimeout = 180 * time.Second

// stepRunner executes one approved step's script verbatim and returns its
// combined output and exit code. Injectable for tests; production writes
// the approved text byte-exact to a file and invokes the tool's
// interpreter on the FILE - no shell ever parses the script's content, so
// here-strings and embedded quotes survive intact (the first live run
// died to exactly that: a C# here-string inside a powershell -Command
// wrapper, its terminator eaten by cmd's quote handling).
type stepRunner func(tool, script string) (output string, exitCode int)

var stepExts = map[string]string{"powershell": ".ps1", "python": ".py", "cmd": ".cmd", "sh": ".sh"}

// defaultStepRunner writes the approved script to a file and runs it with
// the tool's interpreter. Windows-first (the deck's execution box);
// non-Windows dev fallbacks included.
var defaultStepRunner stepRunner = func(tool, script string) (string, int) {
	ext, ok := stepExts[strings.ToLower(tool)]
	if !ok {
		return fmt.Sprintf("unsupported tool for automated execution: %q (supported: powershell, python, cmd, sh)", tool), 1
	}
	f, err := os.CreateTemp("", fmt.Sprintf("theseus-plan-step-*%s", ext))
	if err != nil {
		return "could not create the step file: " + err.Error(), 1
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.WriteString(script); err != nil {
		f.Close()
		return "could not write the step file: " + err.Error(), 1
	}
	f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), planStepTimeout)
	defer cancel()
	var cmd *exec.Cmd
	switch strings.ToLower(tool) {
	case "powershell":
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", name)
		} else {
			cmd = exec.CommandContext(ctx, "pwsh", "-NoProfile", "-File", name) // dev boxes without powershell fail cleanly
		}
	case "python":
		cmd = exec.CommandContext(ctx, "python", name)
	case "cmd":
		cmd = exec.CommandContext(ctx, "cmd", "/c", name)
	default:
		cmd = exec.CommandContext(ctx, "sh", name)
	}
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		code = -1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
	}
	return string(out), code
}

// PlanThread is the synthetic thread a plan's receipts record under: the
// step outputs are tool_result events on it, so dynamic claims citing a
// probe output machine-verify through the exact existing path.
func PlanThread(planID int64) string { return fmt.Sprintf("plan-%d", planID) }

// procedureRuns tracks in-flight runs: the next step to run (set when a
// pause happens), and the cancel func for aborts.
type procedureRuns struct {
	mu      sync.Mutex
	next    map[int64]int
	cancels map[int64]context.CancelFunc
	stepRun stepRunner
}

// ExecuteProcedure runs an APPROVED plan's steps verbatim, in order, recording
// everything. It is a courier, not an author: no model, no interpretation,
// no improvisation - approved text runs byte-identical or the run pauses.
//
// A failed step (exit != 0) PAUSES the run: status stays "executing", the
// failure is recorded, and the operator decides - Resume (continues past
// the failed step; re-running it needs an amended plan), Abort, or nothing.
func (e *Engine) ExecuteProcedure(ws config.Project, planID int64) error {
	if err := e.RequireLane(ws, pack.LaneExecution); err != nil {
		return err
	}
	p, err := e.DB.Procedure(ws.ID, planID)
	if err != nil {
		return err
	}
	// The gate is the transition itself: only an approved plan can move to
	// executing, and the store refuses every other path.
	if err := e.DB.SetProcedureStatus(ws.ID, planID, "executing", ""); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.plans.mu.Lock()
	e.plans.cancels[planID] = cancel
	start := e.plans.next[planID]
	e.plans.mu.Unlock()
	go e.runPlanSteps(ctx, ws, p, start)
	return nil
}

// ResumePlan continues a paused run PAST the failed step (re-running it
// requires an amended plan with a fresh signature). A run that was never
// paused has nothing to resume.
func (e *Engine) ResumeProcedure(ws config.Project, planID int64) error {
	if err := e.RequireLane(ws, pack.LaneExecution); err != nil {
		return err
	}
	p, err := e.DB.Procedure(ws.ID, planID)
	if err != nil {
		return err
	}
	if p.Status != "executing" {
		return fmt.Errorf("plan is %s; only a paused executing run can resume", p.Status)
	}
	e.plans.mu.Lock()
	if e.plans.cancels[planID] != nil {
		e.plans.mu.Unlock()
		return fmt.Errorf("plan %d is already running", planID)
	}
	next, ok := e.plans.next[planID]
	if !ok {
		e.plans.mu.Unlock()
		return fmt.Errorf("plan %d is not paused on a step", planID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.plans.cancels[planID] = cancel
	delete(e.plans.next, planID)
	e.plans.mu.Unlock()
	go e.runPlanSteps(ctx, ws, p, next)
	return nil
}

// AbortPlan cancels a run and marks the plan aborted. Aborted is final:
// re-draft a plan instead.
func (e *Engine) AbortProcedure(ws config.Project, planID int64) error {
	e.plans.mu.Lock()
	cancel := e.plans.cancels[planID]
	delete(e.plans.cancels, planID)
	delete(e.plans.next, planID)
	e.plans.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return e.DB.SetProcedureStatus(ws.ID, planID, "aborted", "")
}

func (e *Engine) runPlanSteps(ctx context.Context, ws config.Project, p store.Procedure, start int) {
	defer func() {
		e.plans.mu.Lock()
		delete(e.plans.cancels, p.ID)
		e.plans.mu.Unlock()
	}()
	// Prior recorded outputs (a resumed run has earlier steps on disk), so
	// captures can reach back before this loop's start.
	priorOutputs, _ := e.DB.PlanRuns(p.ID)
	for i := start; i < len(p.Steps); i++ {
		select {
		case <-ctx.Done():
			return // aborted
		default:
		}
		s := p.Steps[i]
		script := s.Script
		// A declared capture is deterministic substitution of approved
		// rules: extract from a prior step's RECORDED output, replace the
		// placeholder. Nothing is improvised; both scripts are recorded.
		if s.Placeholder != "" && s.Capture != "" {
			script = substituteCapture(priorOutputs, i, s, script)
		}
		run := e.plans.stepRun
		if run == nil {
			run = defaultStepRunner
		}
		began := time.Now()
		output, code := run(s.Tool, script)
		rec := store.PlanRun{
			ProjectID: ws.ID, PlanID: p.ID, StepIndex: i,
			Description: s.Description, Script: s.Script, ScriptRun: script, Output: output,
			ExitCode: code, DurationMS: time.Since(began).Milliseconds(),
		}
		_ = e.DB.AddPlanRun(&rec)
		priorOutputs = append(priorOutputs, rec)
		// The receipts corpus: the output is also a recorded tool_result on
		// the plan's synthetic thread, so dynamic claims citing it
		// machine-verify through the existing path, unchanged.
		payload, _ := json.Marshal(map[string]any{
			"id": fmt.Sprintf("step-%d-%d", p.ID, i), "is_error": code != 0,
			"text": truncateForEvent(output), "chars": len(output),
		})
		_ = e.DB.AddEvent(&store.Event{
			ThreadID: PlanThread(p.ID), RunID: fmt.Sprintf("plan-%d", p.ID),
			Agent: "executor", Kind: "tool_result", Payload: payload,
		})
		rc := runCtx{ws: ws, thread: store.Thread{ID: PlanThread(p.ID)}, runID: fmt.Sprintf("plan-%d", p.ID)}
		e.emit(rc, "executor", "plan_step", map[string]any{
			"plan_id": p.ID, "step": i + 1, "of": len(p.Steps), "description": s.Description,
			"exit_code": code, "duration_ms": rec.DurationMS, "output_head": truncateForEvent(output[:min(len(output), 200)]),
		})
		if code != 0 {
			// Pause: the operator decides. Resume continues PAST this step.
			e.plans.mu.Lock()
			e.plans.next[p.ID] = i + 1
			e.plans.mu.Unlock()
			return
		}
	}
	_ = e.DB.SetProcedureStatus(ws.ID, p.ID, "completed", "")
}

// substituteCapture extracts the first capture group of step.Capture from
// the recorded output of the step at FromStep (0 = the previous executed
// step) and replaces every occurrence of the placeholder. No match: the
// template runs untouched and its own guard speaks.
func substituteCapture(prior []store.PlanRun, currentIndex int, s store.ProcedureStep, script string) string {
	from := s.FromStep
	if from == 0 {
		if currentIndex == 0 || len(prior) == 0 {
			return script
		}
		from = prior[len(prior)-1].StepIndex
	}
	var src string
	for _, r := range prior {
		if r.StepIndex == from {
			src = r.Output
			break
		}
	}
	if src == "" {
		return script
	}
	re, err := regexp.Compile(s.Capture)
	if err != nil {
		return script
	}
	m := re.FindStringSubmatch(src)
	if m == nil || len(m) < 2 || m[1] == "" {
		return script
	}
	return strings.ReplaceAll(script, s.Placeholder, m[1])
}

func truncateForEvent(s string) string {
	if len(s) <= 24000 {
		return s
	}
	return s[:24000] + "\n… (truncated; full output in the plan run record)"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ReplayAppendix assembles the run record into the disclosure appendix:
// every approved script, its exact output, exit code and duration, in
// order. This is what a program's reviewer reads to replay the validation.
func ReplayAppendix(db *store.DB, wsID string, p store.Procedure) (string, error) {
	runs, err := db.PlanRuns(p.ID)
	if err != nil {
		return "", err
	}
	revs, err := db.PlanRevisions(p.ID)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Validation run appendix — plan %d: %s\n\n", p.ID, p.Title)
	fmt.Fprintf(&b, "**Status:** %s · **Scope:** %s\n\n", p.Status, truncateForEvent(p.Scope))
	if p.NoGo != "" {
		fmt.Fprintf(&b, "**NO-GO honored:** %s\n\n", p.NoGo)
	}
	if len(revs) > 0 {
		b.WriteString("## Pivot chain\n\n")
		b.WriteString("The plan was a living document: executed steps are immutable history; pending steps were rewritten as the work changed shape. Amendments, oldest first:\n\n")
		for i, r := range revs {
			fmt.Fprintf(&b, "%d. **%s** — prior plan: %d steps", i+1, r.Reason, len(r.Steps))
			if i+1 < len(revs) {
				fmt.Fprintf(&b, ", superseded shape: %d steps", len(revs[i+1].Steps))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	if len(runs) == 0 {
		b.WriteString("_No steps executed._\n")
		return b.String(), nil
	}
	b.WriteString("## Final executed sequence\n\n")
	for _, r := range runs {
		fmt.Fprintf(&b, "## Step %d — %s\n\n", r.StepIndex+1, r.Description)
		if r.Origin == "thread" {
			b.WriteString("_Run from the execution thread via run_step; the plan's step array never carried it._\n\n")
		}
		fmt.Fprintf(&b, "```\n%s\n```\n\n", r.Script)
		fmt.Fprintf(&b, "**exit %d · %dms**\n\n```\n%s\n```\n\n", r.ExitCode, r.DurationMS, truncateForEvent(r.Output))
	}
	return b.String(), nil
}
