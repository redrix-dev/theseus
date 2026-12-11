package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/guard"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/kb"
	"github.com/redrix-dev/theseus/internal/store"
)

type dispatchDeps struct {
	rc  runCtx
	app config.App
	sem chan struct{}
}

// dispatchTool lets the lead hand one bounded intent to a fresh worker
// (ARTEX's planner/worker split). The worker gets its own small context, the
// worker role's tools and turn budget, and writes into the shared knowledge
// base; the lead gets back the worker's summary and the claims it recorded.
//
// deps is nil when only the description is needed (the tool catalog).
func (e *Engine) dispatchTool(ws config.Project, sc kb.Scope, runID string, deps *dispatchDeps) tool.CoreTool {
	if deps != nil {
		n := ws.MaxWorkers
		if n < 1 {
			n = 1
		}
		deps.sem = make(chan struct{}, n)
	}
	yes := func(json.RawMessage) bool { return true }
	return tool.Build(tool.Spec{
		Name: "dispatch_worker",
		Description: "Hand one focused intent to a worker agent with a fresh context. " +
			"Good intents name the function(s) or data by address and say what question to answer and why it matters. " +
			"Several calls in one turn run in parallel. Returns the worker's summary and the ids of claims it recorded.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"intent":    map[string]any{"type": "string", "description": "What to find out, e.g. \"Determine what FUN_140012a40 does with its second argument and name it.\""},
				"addresses": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Function or data addresses the intent is about."},
				"context":   map[string]any{"type": "string", "description": "What is already known that the worker needs."},
			},
			"required": []string{"intent"},
		},
		// Read-only from the loop's view so parallel dispatches run concurrently;
		// the worker's own tools carry their own permissions.
		ReadOnly:   yes,
		Concurrent: yes,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			if deps == nil {
				return tool.Errorf("dispatch is not available here"), nil
			}
			var a struct {
				Intent    string   `json:"intent"`
				Addresses []string `json:"addresses"`
				Context   string   `json:"context"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Intent) == "" {
				return tool.Errorf("intent is required"), nil
			}
			select {
			case deps.sem <- struct{}{}:
				defer func() { <-deps.sem }()
			case <-ctx.Done():
				return tool.Errorf("cancelled while waiting for a free worker"), nil
			}
			return e.runWorker(ctx, deps, a.Intent, a.Addresses, a.Context, "lead"), nil
		},
	})
}

// knownClaimsCap bounds the claims inlined into a worker's birth prompt.
// Each line is ~30 tokens; the cap keeps the block under ~350 tokens even
// against an address with the whole KB recorded on it.
const knownClaimsCap = 12

// knownClaimsBlock renders the "already known" section of a worker's birth
// prompt. Bounded: the block is inline context at birth, and a
// small-context model's window cannot absorb "every claim ever recorded at
// these addresses" (run 5: a 7,505-token birth prompt, both workers dead on
// turn 2). The kb_list pointer covers the tail.
func knownClaimsBlock(db *store.DB, workspaceID string, addrs []string) (string, error) {
	seen := map[int64]bool{}
	var known []string
	dropped := 0
	for _, ad := range addrs {
		fs, err := db.Claims(workspaceID, ad)
		if err != nil {
			return "", err
		}
		for _, f := range fs {
			if seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			if len(known) >= knownClaimsCap {
				dropped++
				continue
			}
			known = append(known, truncate(fmt.Sprintf("  %d [%s/%s] @%s %s", f.ID, f.Confidence, f.Source, f.Address, f.Claim), 160))
		}
	}
	if len(known) == 0 {
		return "", nil
	}
	var b strings.Builder
	b.WriteString("\nAlready in the knowledge base about these addresses:\n" + strings.Join(known, "\n") + "\n")
	if dropped > 0 {
		fmt.Fprintf(&b, "(+%d more recorded claims; read kb_list if you need them.)\n", dropped)
	}
	return b.String(), nil
}

// microWorkerMaxTurns caps a micro worker's turn budget: a single read,
// a record, and a wrap-up.
const microWorkerMaxTurns = 4

// microRole applies the micro turn cap when the project asks for it.
func microRole(ws config.Project, role config.Role) config.Role {
	if !ws.Micro() {
		return role
	}
	if role.MaxTurns <= 0 || role.MaxTurns > microWorkerMaxTurns {
		role.MaxTurns = microWorkerMaxTurns
	}
	return role
}

func (e *Engine) runWorker(ctx context.Context, d *dispatchDeps, intent string, addrs []string, extra string, origin string) tool.Result {
	rc := d.rc
	label := fmt.Sprintf("worker-%d", e.workerN.Add(1))
	role := rc.ws.Worker
	if rc.ws.Micro() {
		// One read, one record, stop: turns beyond this overflow a small
		// window before compaction can act (measured: turn-3 deaths).
		role = microRole(rc.ws, role)
	}
	p, err := e.profileFor(d.app, rc.ws, role, rc.ws.Lead.Profile, inference.RoleWorker)
	if err != nil {
		return tool.Errorf(err.Error())
	}
	e.warnWindow(rc, label, p)
	tools, warnings := e.toolsFor(ctx, rc, d.app, role, label, false)
	for _, w := range warnings {
		e.emit(rc, label, "notice", map[string]string{"text": w})
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Intent: %s\n", intent)
	if len(addrs) > 0 {
		fmt.Fprintf(&b, "Addresses: %s\n", strings.Join(addrs, ", "))
	}
	if strings.TrimSpace(extra) != "" {
		fmt.Fprintf(&b, "\nContext from the lead:\n%s\n", extra)
	}
	// Claims already recorded about these addresses, so the worker builds on
	// them (bounded — see knownClaimsBlock).
	if block, err := knownClaimsBlock(e.DB, rc.ws.ID, addrs); err == nil && block != "" {
		b.WriteString(block)
	}

	// The intent is a record, not a tool argument: it outlives this run and
	// the planner asks what has already been tried.
	rec := store.Intent{ProjectID: rc.ws.ID, ObjectiveID: rc.objectiveID, ThreadID: rc.thread.ID, RunID: rc.runID, Agent: label, Text: intent, Origin: origin}
	_ = e.DB.AddIntent(&rec)

	before, _ := e.DB.Claims(rc.ws.ID, "")
	e.emit(rc, label, "worker_start", map[string]any{"intent": intent, "addresses": addrs, "profile": p.Name, "intent_id": rec.ID})
	started := time.Now()
	wctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	br := &guard.Breaker{Limit: rc.ws.FailLimit(), Cancel: cancel}
	text, term := e.runAgent(wctx, rc, agentSpec{label: label, infRole: inference.RoleWorker, role: role, profile: p, tools: tools, breaker: br}, b.String())
	reason, errText := reasonOf(wctx, term)

	after, _ := e.DB.Claims(rc.ws.ID, "")
	var ids []string
	for _, f := range after[len(before):] {
		if f.Agent == label {
			ids = append(ids, fmt.Sprint(f.ID))
		}
	}
	status := "done"
	if reason != "completed" {
		status = "failed"
	}
	if rec.ID > 0 {
		_ = e.DB.SetIntentStatus(rec.ID, status)
	}
	e.emit(rc, label, "worker_end", map[string]any{"reason": reason, "error": errText, "turns": term.Turns, "seconds": time.Since(started).Seconds(), "claims": ids, "intent_id": rec.ID})

	var out strings.Builder
	fmt.Fprintf(&out, "%s finished (%s, %d turns).\n", label, reason, term.Turns)
	if errText != "" {
		fmt.Fprintf(&out, "Error: %s\n", errText)
	}
	if len(ids) > 0 {
		fmt.Fprintf(&out, "Claims recorded: %s\n", strings.Join(ids, ", "))
	} else {
		out.WriteString("Claims recorded: none\n")
	}
	if strings.TrimSpace(text) != "" {
		out.WriteString("\nSummary:\n" + strings.TrimSpace(text))
	}
	return tool.Result{Content: []llm.ContentBlock{llm.TextBlock(out.String())}, IsError: reason != "completed" && reason != "max_turns"}
}
