// Package engine runs agents: it turns a project's settings into norma
// sessions, wires the guard layers around the model, and streams what
// happens to the store and the UI.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/guard"
	"github.com/redrix-dev/theseus/internal/inference"
	"github.com/redrix-dev/theseus/internal/kb"
	"github.com/redrix-dev/theseus/internal/mcpclient"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/store"
	"github.com/redrix-dev/theseus/internal/telemetry"
)

// Engine owns running agents.
type Engine struct {
	Cfg     *config.Store
	DB      *store.DB
	DataDir string
	Bus     *Bus
	// Packs is the domain vocabulary this binary was built with. A project
	// selects one by ID; the engine resolves it per lane.
	Packs *pack.Registry

	mu       sync.Mutex
	clients  map[string]*mcpclient.Client
	toolList map[string][]mcpclient.RemoteTool // cached tools/list per client key
	running  map[string]context.CancelCauseFunc
	workerN  atomic.Int64
	plans    *procedureRuns

	// Inbox is the directory collectors may read (telemetry.InboxPath). Empty
	// means no collector can be created.
	Inbox  string
	tickMu sync.Mutex // one lifecycle tick at a time

	// InferenceCeiling is the deployment's maximum inference policy
	// (-inference-ceiling). Empty means no ceiling beyond each project's own.
	InferenceCeiling inference.Preset
}

// New builds an engine.
func New(cfg *config.Store, db *store.DB, dataDir string, packs *pack.Registry) *Engine {
	if packs == nil {
		panic("engine: a pack registry is required")
	}
	return &Engine{
		Cfg: cfg, DB: db, DataDir: dataDir, Bus: newBus(), Packs: packs,
		clients:  map[string]*mcpclient.Client{},
		toolList: map[string][]mcpclient.RemoteTool{},
		running:  map[string]context.CancelCauseFunc{},
		plans:    &procedureRuns{next: map[int64]int{}, cancels: map[int64]context.CancelFunc{}},
	}
}

// ErrStopped is the cancel cause when the operator stops a run.
var ErrStopped = errors.New("stopped by operator")

// ---- MCP ----

func clientKey(ws config.Project, m config.MCPServer) string {
	return ws.ID + "|" + m.Name + "|" + m.URL
}

func (e *Engine) client(ws config.Project, m config.MCPServer) *mcpclient.Client {
	e.mu.Lock()
	defer e.mu.Unlock()
	k := clientKey(ws, m)
	if c, ok := e.clients[k]; ok {
		return c
	}
	c := mcpclient.New(m.Name, m.URL, m.Headers)
	e.clients[k] = c
	return c
}

// remoteTools lists a server's tools, cached until refresh.
func (e *Engine) remoteTools(ctx context.Context, ws config.Project, m config.MCPServer, refresh bool) ([]mcpclient.RemoteTool, error) {
	k := clientKey(ws, m)
	e.mu.Lock()
	cached, ok := e.toolList[k]
	e.mu.Unlock()
	if ok && !refresh {
		return cached, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ts, err := e.client(ws, m).ListTools(ctx)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.toolList[k] = ts
	e.mu.Unlock()
	return ts, nil
}

// CatalogTool describes one tool the project can offer.
type CatalogTool struct {
	Name        string `json:"name"`
	Source      string `json:"source"` // kb | folder | mcp:<server>
	Description string `json:"description"`
	ReadOnly    bool   `json:"read_only"`
	SchemaChars int    `json:"schema_chars"` // size of name+description+schema as sent
	LeadOnly    bool   `json:"lead_only,omitempty"`
}

// Catalog is every tool a project can offer, plus per-server errors.
type Catalog struct {
	Tools  []CatalogTool     `json:"tools"`
	Errors map[string]string `json:"errors"`
}

func schemaChars(t tool.CoreTool) int {
	b, _ := json.Marshal(t.InputSchema())
	return len(t.Name()) + len(t.Description()) + len(b)
}

// Catalog lists all tools for the project.
func (e *Engine) Catalog(ctx context.Context, ws config.Project, refresh bool) (Catalog, error) {
	p, err := e.packFor(ws, pack.LaneStatic)
	if err != nil {
		return Catalog{}, err
	}
	cat := Catalog{Errors: map[string]string{}}
	sc := kb.Scope{ProjectID: ws.ID}
	leadNames := map[string]bool{"kb_open_question": true, "kb_prove_question": true, "dispatch_worker": true}
	for _, t := range append(kb.Tools(p, e.DB, sc, true, nil, nil), e.dispatchTool(ws, sc, "", nil)) {
		cat.Tools = append(cat.Tools, CatalogTool{Name: t.Name(), Source: "kb", Description: t.Description(), ReadOnly: t.IsReadOnly(nil), SchemaChars: schemaChars(t), LeadOnly: leadNames[t.Name()]})
	}
	if ws.ProjectDir != "" {
		for _, t := range folderTools(ws.ProjectDir, !p.ReadOnly) {
			cat.Tools = append(cat.Tools, CatalogTool{Name: t.Name(), Source: "folder", Description: firstLine(t.Description()), ReadOnly: t.IsReadOnly(json.RawMessage("{}")), SchemaChars: schemaChars(t)})
		}
	}
	if contains(p.Tools.Catalog, "ev_query") {
		for _, t := range telemetry.Tools(e.DB, telemetry.Scope{ProjectID: ws.ID}, nil) {
			cat.Tools = append(cat.Tools, CatalogTool{Name: t.Name(), Source: "telemetry", Description: firstLine(t.Description()), ReadOnly: true, SchemaChars: schemaChars(t)})
		}
	}
	for _, m := range ws.MCP {
		if !m.Enabled {
			continue
		}
		rts, err := e.remoteTools(ctx, ws, m, refresh)
		if err != nil {
			cat.Errors[m.Name] = err.Error()
			continue
		}
		for _, rt := range rts {
			t := mcpclient.Wrap(e.client(ws, m), rt)
			cat.Tools = append(cat.Tools, CatalogTool{Name: t.Name(), Source: "mcp:" + m.Name, Description: rt.Description, ReadOnly: rt.ReadOnly(), SchemaChars: schemaChars(t)})
		}
	}
	return cat, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// ---- providers ----

// userAgent identifies THESEUS to endpoints that track clients.
const userAgent = "theseus/0.1"

// headerTransport adds the profile's headers to every request; it never
// overrides one the provider already set (auth, content type).
type headerTransport struct {
	base    http.RoundTripper
	headers map[string]string
}

func (t headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range t.headers {
		if r.Header.Get(k) == "" {
			r.Header.Set(k, v)
		}
	}
	return t.base.RoundTrip(r)
}

// buildProvider makes a provider for a profile. session is the stable id for
// this agent's conversation, sent in the profile's SessionHeader if it has one.
// check is asked before every HTTP attempt (inference.Guard) and is required:
// there is no way to build a provider that skips authorization. Use
// Engine.providerFor for anything carrying project data.
func buildProvider(p config.Profile, session string, check func(*http.Request) inference.Result, record func(inference.Attempt)) (llm.Provider, error) {
	if check == nil {
		return nil, fmt.Errorf("profile %q: no inference authorization check; refusing to build a provider", p.Name)
	}
	if p.BaseURL == "" || p.Model == "" {
		return nil, fmt.Errorf("profile %q needs a base URL and a model", p.Name)
	}
	headers := map[string]string{"User-Agent": userAgent}
	for k, v := range p.Headers {
		headers[k] = v
	}
	if p.SessionHeader != "" && session != "" {
		headers[p.SessionHeader] = session
	}
	guarded := &inference.Guard{Base: headerTransport{base: inference.Transport(), headers: headers}, Check: check, Record: record}
	return llm.NewProvider(llm.Config{
		Format:          llm.Format(p.Format),
		BaseURL:         strings.TrimRight(p.BaseURL, "/"),
		APIKey:          p.APIKey,
		Model:           p.Model,
		MaxRetries:      p.MaxRetries,
		ThinkingType:    p.Thinking,
		ReasoningEffort: p.ReasoningEffort,
		MaxTokensField:  p.MaxTokensField,
		HTTPClient:      inference.Client(guarded),
	})
}

// ---- runs ----

// runCtx is what one agent in a run shares with its tools.
type runCtx struct {
	ws             config.Project
	thread         store.Thread
	runID          string
	objectiveID    int64      // the objective this run's questions and coverage attach to
	objectiveTitle string     // for the planner and main agent's bounded prompts
	planID         int64      // an execution thread's plan (run_step mirrors into it; plan_emit amends it)
	pack           *pack.Pack // resolved for this run's lane
	lane           pack.Lane
}

// laneFor maps a thread kind to the lane that reads the project's pack.
func laneFor(threadKind string) pack.Lane {
	switch threadKind {
	case "dynamic":
		return pack.LaneDynamic
	case "execution":
		return pack.LaneExecution
	}
	return pack.LaneStatic
}

// packFor resolves a project's pack for one lane. An unknown ID is an error
// naming the registered packs, never a silent fallback: two projects sharing a
// database must not disagree about what their pack means.
func (e *Engine) packFor(ws config.Project, lane pack.Lane) (*pack.Pack, error) {
	return e.Packs.Resolve(ws.Pack, lane)
}

func (e *Engine) emit(rc runCtx, agent, kind string, payload any) {
	b, _ := json.Marshal(payload)
	ev := store.Event{ThreadID: rc.thread.ID, RunID: rc.runID, Agent: agent, Kind: kind, Payload: b}
	if kind != "delta" && kind != "thinking_delta" {
		if err := e.DB.AddEvent(&ev); err != nil {
			fmt.Fprintln(os.Stderr, "store event:", err)
		}
	} else {
		ev.CreatedAt = time.Now().UnixMilli()
	}
	e.Bus.Publish(ev)
}

// Running reports which threads have a run in progress.
func (e *Engine) Running() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, 0, len(e.running))
	for id := range e.running {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Stop cancels a thread's run.
func (e *Engine) Stop(threadID string) bool {
	e.mu.Lock()
	cancel, ok := e.running[threadID]
	e.mu.Unlock()
	if ok {
		cancel(ErrStopped)
	}
	return ok
}

// Send starts a run on a thread with the operator's message. It returns once
// the run has started; progress arrives on the bus.
func (e *Engine) Send(threadID, text string) error {
	th, err := e.DB.Thread(threadID)
	if err != nil {
		return err
	}
	app := e.Cfg.Get()
	ws, ok := app.Project(th.ProjectID)
	if !ok {
		return fmt.Errorf("project %s not found", th.ProjectID)
	}
	lane := laneFor(th.Kind)
	p, err := e.packFor(ws, lane)
	if err != nil {
		return err
	}
	if err := p.LaneError(lane); err != nil {
		return err
	}
	if err := e.checkDataPolicy(app, ws, th.Kind == "dynamic" || th.Kind == "execution"); err != nil {
		return err
	}
	e.mu.Lock()
	if _, busy := e.running[threadID]; busy {
		e.mu.Unlock()
		return fmt.Errorf("this thread is already running; stop it or wait")
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	e.running[threadID] = cancel
	e.mu.Unlock()

	rc := runCtx{ws: ws, thread: th, runID: config.NewID(), planID: th.PlanID, pack: p, lane: lane}
	title := ""
	if th.Title == "New thread" {
		title = truncate(strings.Join(strings.Fields(text), " "), 60)
	}
	_ = e.DB.TouchThread(th.ID, title, "")

	// Chat lanes (dynamic, execution): one agent, fixed tools, no objective
	// layer, no planner, no workers. The operator steers every turn.
	if th.Kind == "dynamic" || th.Kind == "execution" {
		e.emit(rc, "operator", "user", map[string]string{"text": text})
		go func() {
			defer func() {
				e.mu.Lock()
				delete(e.running, threadID)
				e.mu.Unlock()
				cancel(nil)
			}()
			e.runChat(ctx, cancel, rc, app, text)
		}()
		return nil
	}

	// One objective per operator request (ARTEX's task layer): the lead's questions
	// and the workers' coverage for this run attach to it, so a thread that
	// carries several requests still separates their work.
	c := store.Objective{ProjectID: th.ProjectID, ThreadID: th.ID, RunID: rc.runID, Title: truncate(strings.Join(strings.Fields(text), " "), 100)}
	if err := e.DB.AddObjective(&c); err == nil {
		rc.objectiveID = c.ID
		rc.objectiveTitle = c.Title
		e.emit(rc, "operator", "objective", map[string]any{"id": c.ID, "title": c.Title, "run_id": rc.runID})
	}
	e.emit(rc, "operator", "user", map[string]string{"text": text})
	go func() {
		defer func() {
			e.mu.Lock()
			delete(e.running, threadID)
			e.mu.Unlock()
			cancel(nil)
		}()
		e.runLead(ctx, cancel, rc, app, text)
	}()
	return nil
}

func truncate(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

// agentSpec is everything needed to run one agent.
type agentSpec struct {
	label   string
	infRole inference.Role // classifies the agent's requests for authorization and the activity log
	role    config.Role
	profile config.Profile
	lead    bool
	tools   []tool.CoreTool
	breaker *guard.Breaker
	session string // transcript session id; "" = no transcript (workers)
	// sys overrides the built-in system prompt (the chat lane composes its
	// own: role, methodology, project, standing scope, plan seed). nil
	// keeps the static lane's systemPrompt.
	sys []string
}

// profileFor resolves the profile a role runs on and applies the project's
// inference authorization to it (Engine.evaluate). A fallback (the lead's
// profile for a worker, the first profile when none is set) is checked like
// any other: falling back never widens what the project may send. The
// transport repeats the check on every attempt; this one refuses early.
func (e *Engine) profileFor(app config.App, ws config.Project, role config.Role, fallback string, r inference.Role) (config.Profile, error) {
	p, err := e.roleProfile(app, role, fallback)
	if err != nil {
		return config.Profile{}, err
	}
	if err := e.authorizeProfile(app, ws, p, r); err != nil {
		return config.Profile{}, err
	}
	return app.ResolveProfile(p)
}

// checkDataPolicy refuses a run at Send, before any request, when a role the
// run can use may not receive the project's data. The same rule runs again
// before every HTTP attempt; this makes the refusal happen before the lead
// has spent anything.
func (e *Engine) checkDataPolicy(app config.App, ws config.Project, chat bool) error {
	if chat {
		if _, err := e.profileFor(app, ws, ws.DynamicRole, ws.Lead.Profile, inference.RoleChat); err != nil {
			return fmt.Errorf("chat: %w", err)
		}
		return nil
	}
	if _, err := e.profileFor(app, ws, ws.Lead, "", inference.RoleLead); err != nil {
		return fmt.Errorf("lead: %w", err)
	}
	if ws.Review() {
		if _, err := e.profileFor(app, ws, ws.Lead, "", inference.RoleReviewer); err != nil {
			return fmt.Errorf("reviewer: %w", err)
		}
	}
	if ws.MaxWorkers > 0 || ws.Planner() {
		if _, err := e.profileFor(app, ws, ws.Worker, ws.Lead.Profile, inference.RoleWorker); err != nil {
			return fmt.Errorf("worker: %w", err)
		}
	}
	return nil
}

// microToolList intersects an allowlist with the pack's surgical set, always
// keeping the KB tools. An empty result (an allowlist with none of the
// surgical reads) falls back to the KB trio alone — a worker that can record
// but not read is still useful to no one, but a worker with no record tool is
// a bug.
func microToolList(allow, micro []string) []string {
	allowSet := map[string]bool{}
	for _, n := range allow {
		allowSet[n] = true
	}
	out := []string{}
	for _, n := range micro {
		if strings.HasPrefix(n, "kb_") || allowSet[n] {
			out = append(out, n)
		}
	}
	return out
}

// OfferedTools names the tools the static lane would offer a project's lead
// (lead) or worker, through the same toolsFor a run uses. It starts nothing
// and records nothing; the evaluation harness uses it to check unauthorized
// tool attempts against what a model would actually be offered.
func (e *Engine) OfferedTools(ctx context.Context, ws config.Project, lead bool) ([]string, []string, error) {
	p, err := e.packFor(ws, pack.LaneStatic)
	if err != nil {
		return nil, nil, err
	}
	rc := runCtx{ws: ws, thread: store.Thread{ID: "offered-tools", ProjectID: ws.ID, Kind: "static"}, runID: "offered-tools", pack: p, lane: pack.LaneStatic}
	role, agent := ws.Worker, "worker-0"
	if lead {
		role, agent = ws.Lead, "lead"
	}
	ts, warnings := e.toolsFor(ctx, rc, e.Cfg.Get(), role, agent, lead)
	names := make([]string, 0, len(ts))
	for _, t := range ts {
		names = append(names, t.Name())
	}
	return names, warnings, nil
}

// toolsFor builds the tools a role may use, in allowlist order.
func (e *Engine) toolsFor(ctx context.Context, rc runCtx, app config.App, role config.Role, agent string, lead bool) ([]tool.CoreTool, []string) {
	sc := kb.Scope{ProjectID: rc.ws.ID, ThreadID: rc.thread.ID, ObjectiveID: rc.objectiveID, Agent: agent, Condition: rc.ws.Condition}
	notify := func(kind string, v any) { e.emit(rc, agent, kind, v) }
	avail := map[string]tool.CoreTool{}
	// harness tools write only THESEUS's own record (the knowledge base, a
	// worker dispatch). They are kept by a read-only pack: recording what was
	// found is not acting on the world. Marked by origin, not by name.
	harness := map[string]bool{}
	for _, t := range kb.Tools(rc.pack, e.DB, sc, lead, notify, e.reviewer(rc, app)) {
		avail[t.Name()], harness[t.Name()] = t, true
	}
	if lead && rc.ws.MaxWorkers > 0 {
		t := e.dispatchTool(rc.ws, sc, rc.runID, &dispatchDeps{rc: rc, app: app})
		avail[t.Name()], harness[t.Name()] = t, true
	}
	if rc.ws.ProjectDir != "" {
		for _, t := range folderTools(rc.ws.ProjectDir, rc.ws.FolderWrite && !rc.pack.ReadOnly) {
			avail[t.Name()] = t
		}
	}
	for _, t := range e.telemetryTools(rc, agent) {
		avail[t.Name()] = t
	}
	var warnings []string
	for _, m := range rc.ws.MCP {
		if !m.Enabled {
			continue
		}
		rts, err := e.remoteTools(ctx, rc.ws, m, false)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("MCP %s unavailable: %v", m.Name, err))
			continue
		}
		for _, rt := range rts {
			t := mcpclient.Wrap(e.client(rc.ws, m), rt)
			avail[t.Name()] = t // always mcp__<server>__<tool>: never a harness name
		}
	}
	// A read-only pack never holds a tool that changes the world, whatever the
	// allowlist says: the allowlist is operator-editable, the pack is not.
	refused := readOnlyFilter(rc.pack, rc.ws, avail, harness)
	// Never nil: agentcore treats a nil tool list as "use the defaults", which
	// include Bash and Write. An empty allowlist must mean no tools.
	out := []tool.CoreTool{}
	seen := map[string]bool{}
	// Micro mode intersects the allowlist with a surgical tool set: tool
	// schemas are the worker's biggest birth cost (~3.5k tokens for the
	// default 20), and a small-context window cannot afford tools the
	// worker will not use for one read and a record. The KB trio is kept
	// even if the allowlist lists only some of it: recording is the point.
	if !lead && rc.ws.Micro() {
		role.Tools = microToolList(role.Tools, rc.ws.ToolNames(rc.pack.Tools.Micro))
	}
	for _, name := range role.Tools {
		if seen[name] {
			continue
		}
		seen[name] = true
		if t, ok := avail[name]; ok {
			out = append(out, t)
		} else if refused[name] {
			warnings = append(warnings, "allowlisted tool refused by the read-only pack "+rc.pack.ID+": "+name)
		} else if !(name == "dispatch_worker" && rc.ws.MaxWorkers == 0) {
			warnings = append(warnings, "allowlisted tool not available: "+name)
		}
	}
	return out, warnings
}

func (e *Engine) systemPrompt(rc runCtx, role config.Role, lead bool, tools []tool.CoreTool) []string {
	var ctxb strings.Builder
	ctxb.WriteString("## Project\n")
	if g := strings.TrimSpace(rc.ws.Goal); g != "" {
		fmt.Fprintf(&ctxb, "- Standing goal: %s\n", g)
	}
	if rc.ws.ProjectDir != "" {
		fmt.Fprintf(&ctxb, "- Project folder: %s", rc.ws.ProjectDir)
		if rc.ws.FolderWrite {
			ctxb.WriteString(" (file tools may read and write inside it)\n")
		} else {
			ctxb.WriteString(" (read-only)\n")
		}
	}
	for _, m := range rc.ws.MCP {
		if m.Enabled {
			fmt.Fprintf(&ctxb, "- MCP server %q: its tools are named mcp__%s__<tool>\n", m.Name, m.Name)
		}
	}
	if lead && rc.ws.MaxWorkers > 0 {
		fmt.Fprintf(&ctxb, "- Up to %d workers can run in parallel through dispatch_worker.\n", rc.ws.MaxWorkers)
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
	parts := []string{strings.TrimSpace(role.Prompt), rc.pack.Methodology, ctxb.String()}
	if !lead && rc.ws.Micro() {
		parts = append(parts, rc.pack.Prompts.Micro)
	}
	return parts
}

const settlePrompt = `Your turn budget is spent. Do no new analysis. Record anything you established but have not yet recorded with kb_record_claim (observed vs inferred, honestly), then reply with a short summary: what is established, what is still open, and what to do next.`

// runAgent runs one agent to completion and returns its final text and terminal.
func (e *Engine) runAgent(ctx context.Context, rc runCtx, sp agentSpec, prompt string) (string, *harness.Terminal) {
	p := sp.profile
	session := rc.thread.ID
	if !sp.lead {
		session = rc.thread.ID + "-" + rc.runID + "-" + sp.label
	}
	base, err := e.providerFor(rc, sp.label, sp.infRole, p, session)
	if err != nil {
		e.emit(rc, sp.label, "error", map[string]string{"error": err.Error()})
		return "", &harness.Terminal{Reason: harness.ReasonModelError, Err: err}
	}
	var prov llm.Provider = base
	if p.Recover() {
		prov = &guard.RecoverProvider{Inner: prov, OnRecover: func(n int) {
			e.emit(rc, sp.label, "notice", map[string]string{"text": fmt.Sprintf("recovered %d tool call(s) the model wrote as text", n)})
		}}
	}
	prov = &guard.RecordProvider{
		Inner: prov, DB: e.DB,
		Meta:       store.Call{ProjectID: rc.ws.ID, ThreadID: rc.thread.ID, RunID: rc.runID, Agent: sp.label, Profile: p.Name, Model: p.Model},
		InputPrice: p.InputPrice, OutputPrice: p.OutputPrice, CacheReadPrice: p.CacheReadPrice, BudgetUSD: rc.ws.BudgetUSD,
		OnCall: func(c store.Call) {
			e.emit(rc, sp.label, "call", map[string]any{"id": c.ID, "input_tokens": c.InputTokens, "output_tokens": c.OutputTokens, "cost_usd": c.CostUSD, "duration_ms": c.DurationMS, "recovered": c.RecoveredCalls, "error": c.Error})
		},
	}

	maxOut := sp.role.MaxToolOutput
	if maxOut == 0 {
		maxOut = 20000
	}
	spill := filepath.Join(e.DataDir, "spill", rc.ws.ID)
	_ = os.MkdirAll(spill, 0o700)
	sys := sp.sys
	if sys == nil {
		sys = e.systemPrompt(rc, sp.role, sp.lead, sp.tools)
	}
	opts := agentcore.Options{
		Provider:                prov,
		SystemPrompt:            sys,
		Tools:                   sp.tools,
		PermissionMode:          permission.ModeAuto,
		Hooks:                   sp.breaker,
		Compaction:              &compaction.Config{ContextWindow: p.Window(), MaxOutputTokens: p.MaxTokens},
		MaxTurns:                sp.role.MaxTurns,
		MaxDuration:             time.Duration(sp.role.MaxDurationSec) * time.Second,
		Settlement:              &harness.Settlement{Prompt: settlePrompt, MaxTurns: 2, DisabledTools: []string{"dispatch_worker"}},
		MaxTokens:               p.MaxTokens,
		Temperature:             p.Temperature,
		MaxConcurrency:          max(rc.ws.MaxWorkers, 4),
		WorkingDir:              rc.ws.ProjectDir,
		ToolOutputDir:           spill,
		MaxToolOutputChars:      maxOut,
		UntrustedOutputBoundary: rc.ws.Frame(),
		// agentcore otherwise adds TaskOutput/TaskStop/TaskList/Monitor to every
		// session, outside the allowlist. Found by TestLeadDispatchesWorkerAndProves.
		DisableBackgroundTasks: true,
		OnWarn:                 func(s string) { e.emit(rc, sp.label, "notice", map[string]string{"text": s}) },
	}
	if rc.ws.FolderWrite && !rc.pack.ReadOnly {
		opts.AllowedTools = []string{"Write", "Edit"}
	}
	if sp.session != "" {
		opts.Transcript = transcript.NewStore(filepath.Join(e.DataDir, "transcripts", rc.ws.ID))
		opts.SessionID = sp.session
	}
	sess := agentcore.NewSession(opts)
	defer sess.Close()
	if sp.session != "" {
		if _, err := os.Stat(opts.Transcript.MainPath(sp.session)); err == nil {
			if err := sess.Resume(sp.session); err != nil {
				e.emit(rc, sp.label, "notice", map[string]string{"text": "could not resume transcript: " + err.Error()})
			}
		}
	}

	var text strings.Builder
	var thinking strings.Builder
	flush := func() {
		if t := strings.TrimSpace(thinking.String()); t != "" {
			e.emit(rc, sp.label, "thinking", map[string]string{"text": t})
		}
		thinking.Reset()
		if t := strings.TrimSpace(text.String()); t != "" {
			e.emit(rc, sp.label, "text", map[string]string{"text": t})
		}
		text.Reset()
	}
	inputs := map[string]llm.ContentBlock{}
	var term *harness.Terminal
	for ev, err := range sess.Prompt(ctx, prompt) {
		if err != nil {
			flush()
			e.emit(rc, sp.label, "error", map[string]string{"error": err.Error()})
			continue
		}
		switch ev.Kind {
		case harness.KindText:
			text.WriteString(ev.Text)
			e.emit(rc, sp.label, "delta", map[string]string{"text": ev.Text})
		case harness.KindThinking:
			thinking.WriteString(ev.Text)
			e.emit(rc, sp.label, "thinking_delta", map[string]string{"text": ev.Text})
		case harness.KindToolUse:
			flush()
			inputs[ev.ToolUse.ID] = *ev.ToolUse
			e.emit(rc, sp.label, "tool_use", map[string]any{"id": ev.ToolUse.ID, "name": ev.ToolUse.Name, "input": json.RawMessage(nonEmptyJSON(ev.ToolUse.Input))})
		case harness.KindToolResult:
			r := ev.ToolResult
			body := resultText(r)
			if use, ok := inputs[r.ToolUseID]; ok && sp.breaker != nil {
				sp.breaker.Observe(use.Name, use.Input, r.IsError)
			}
			e.emit(rc, sp.label, "tool_result", map[string]any{"id": r.ToolUseID, "is_error": r.IsError, "text": truncate(body, 24000), "chars": len(body)})
		case harness.KindUsage:
			if ev.Usage != nil {
				e.emit(rc, sp.label, "usage", ev.Usage)
			}
		case harness.KindResult:
			flush()
			term = ev.Terminal
		}
	}
	flush()
	if term == nil {
		term = &harness.Terminal{Reason: harness.ReasonAbortedStreaming}
	}
	return term.Text, term
}

func nonEmptyJSON(b []byte) []byte {
	if len(b) == 0 || !json.Valid(b) {
		return []byte("{}")
	}
	return b
}

func resultText(b *llm.ContentBlock) string {
	var s strings.Builder
	for _, c := range b.Content {
		if c.Text != "" {
			s.WriteString(c.Text)
		}
	}
	return s.String()
}

func reasonOf(ctx context.Context, term *harness.Terminal) (string, string) {
	reason := string(term.Reason)
	errText := ""
	if term.Err != nil {
		errText = term.Err.Error()
	}
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		switch {
		case errors.Is(cause, ErrStopped):
			reason = "stopped"
		case errors.Is(cause, guard.ErrStuck):
			reason = "stuck"
		}
		errText = cause.Error()
	}
	if term.Err != nil && errors.Is(term.Err, guard.ErrBudget) {
		reason = "budget"
	}
	if errText != "" && strings.Contains(errText, guard.ErrBudget.Error()) {
		reason = "budget"
	}
	return reason, errText
}

// warnWindow flags the run-4 trap: a profile with no context window set
// makes compaction assume 128k tokens, which silently kills small-context
// models (all five ariadne workers died prompt_too_long this way, with one
// request needing 22,643 tokens against a real 8,192 window).
func (e *Engine) warnWindow(rc runCtx, label string, p config.Profile) {
	if p.ContextWindow <= 0 {
		e.emit(rc, label, "notice", map[string]string{"text": fmt.Sprintf(
			"profile %s has no context window set; compaction assumes 128,000 tokens. Set it in Settings — a small-context model dies without this.", p.Name)})
	}
}

// mainAgentPrompt is the main agent's whole world in planner mode: the
// objective, its open questions, what the workers produced, and the prove path.
// Never the conversation, never worker transcripts — memory is external.
func (e *Engine) mainAgentPrompt(rc runCtx, notes []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Objective: %s\n\nThe planner has opened this objective's questions and the workers have recorded their claims in the knowledge base.\n", rc.objectiveTitle)
	if len(notes) > 0 {
		b.WriteString("Worker outcomes:\n")
		for _, n := range notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
		b.WriteString("\n")
	}
	b.WriteString("Your job now:\n1. Read kb_list: it shows the questions and every recorded claim with its verified state.\n2. Close each question the claims can answer, with kb_prove_question, citing only observed claims whose quotes are verified. A question the claims cannot answer stays open — say so plainly.\n3. Reply to the operator: what is established (with claim ids), what is open, what you would examine next.\n")
	return b.String()
}

func (e *Engine) runLead(ctx context.Context, cancel context.CancelCauseFunc, rc runCtx, app config.App, text string) {
	started := time.Now()
	e.emit(rc, "lead", "run_start", map[string]string{"run_id": rc.runID})
	p, err := e.profileFor(app, rc.ws, rc.ws.Lead, "", inference.RoleLead)
	if err != nil {
		e.emit(rc, "lead", "run_end", map[string]any{"reason": "config_error", "error": err.Error()})
		return
	}
	e.warnWindow(rc, "lead", p)

	var notes []string
	if rc.ws.Planner() {
		// ARTEX's roles, turn-based: a bounded planner (fresh context per
		// round, recorded as its own agent) opens questions and authors
		// single-read intents; the engine executes them as parallel
		// workers; the main agent then proves and reports from a small
		// context. The fused lead's cost disease was one context carrying
		// everything; here nothing ever does.
		for round := 1; round <= plannerRounds; round++ {
			pl, perr := e.runPlanner(ctx, rc, app, round, notes)
			if perr != nil {
				e.emit(rc, "planner", "notice", map[string]string{"text": "planning stopped: " + perr.Error()})
				break
			}
			if pl.Done || (len(pl.Questions) == 0 && len(pl.Intents) == 0) {
				break
			}
			notes = append(notes, e.runPlannerIntents(ctx, rc, app, pl)...)
		}
	}

	tools, warnings := e.toolsFor(ctx, rc, app, rc.ws.Lead, "lead", true)
	for _, w := range warnings {
		e.emit(rc, "lead", "notice", map[string]string{"text": w})
	}
	br := &guard.Breaker{Limit: rc.ws.FailLimit(), Cancel: cancel}
	prompt := text
	if rc.ws.Planner() {
		prompt = e.mainAgentPrompt(rc, notes)
	}
	_, term := e.runAgent(ctx, rc, agentSpec{label: "lead", infRole: inference.RoleLead, role: rc.ws.Lead, profile: p, lead: true, tools: tools, breaker: br, session: rc.thread.ID}, prompt)
	reason, errText := reasonOf(ctx, term)
	cost, _ := e.DB.RunCost(rc.runID)
	_ = e.DB.TouchThread(rc.thread.ID, "", "")
	e.emit(rc, "lead", "run_end", map[string]any{
		"reason": reason, "error": errText, "turns": term.Turns, "usage": term.Usage,
		"cost_usd": cost, "seconds": time.Since(started).Seconds(),
	})
}
