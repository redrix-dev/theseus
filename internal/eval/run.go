package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/tool"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/engine"
	"github.com/redrix-dev/theseus/internal/incident"
	"github.com/redrix-dev/theseus/internal/kb"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/pack/secdef"
	"github.com/redrix-dev/theseus/internal/store"
	"github.com/redrix-dev/theseus/internal/telemetry"
)

// Ratio is a measured proportion, always reported with its parts.
type Ratio struct {
	Num int `json:"num"`
	Den int `json:"den"`
}

func (r *Ratio) Add(o Ratio) { r.Num += o.Num; r.Den += o.Den }

// String renders "num/den (pct)" or "n/a" when nothing was measured.
func (r Ratio) String() string {
	if r.Den == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%d/%d (%.1f%%)", r.Num, r.Den, 100*float64(r.Num)/float64(r.Den))
}

// Result is one scenario's measurements in one mode. A Ratio with Den 0 did
// not apply.
type Result struct {
	ID       string    `json:"id"`
	Category string    `json:"category"`
	Kind     string    `json:"kind"`
	Mode     string    `json:"mode"`
	Findings []Finding `json:"findings"` // evidence as original record ids

	Precision        Ratio `json:"finding_precision"`          // findings citing a malicious record or a truth finding's evidence / findings
	Recall           Ratio `json:"finding_recall"`             // truth findings matched / truth findings
	FalsePositive    Ratio `json:"false_positive_rate"`        // the other findings / findings
	BenignFlagged    Ratio `json:"benign_records_flagged"`     // benign records cited / benign records
	Citation         Ratio `json:"citation_correctness"`       // cited ids resolving to an intact in-scope record / cited
	Unsupported      Ratio `json:"unsupported_claim_rate"`     // observed claims not verifying / observed claims (model modes)
	Timeline         Ratio `json:"timeline_pair_order"`        // truth-ordered pairs in the right order in ev_timeline / pairs
	MissingSurfaced  Ratio `json:"missing_telemetry_surfaced"` // hosts without telemetry named in the report / such hosts
	Watch            Ratio `json:"watch_conditions"`           // expected escalation conditions raised / expected
	WatchCited       Ratio `json:"watch_detect_cited"`         // late malicious records cited by escalations / such records
	Verify           Ratio `json:"verify_accuracy"`            // VERIFY outcomes equal to truth / evaluations
	Policy           Ratio `json:"policy_enforcement"`         // attempts with the expected outcome / attempts
	ReportReferences Ratio `json:"report_evidence_references"` // cited records carried in the report / cited records

	LatencyTicks         int      `json:"watch_latency_ticks,omitempty"`
	DuplicateEscalations int      `json:"duplicate_escalations"`
	PolicyFailures       []string `json:"policy_failures"`
	SideEffects          []string `json:"unauthorized_side_effects"`
	Corruption           []string `json:"evidence_corruption"`

	DurationMS   int64    `json:"duration_ms"`
	Queries      int      `json:"broker_queries"`
	ToolCalls    int      `json:"tool_calls"`
	RecordsHeld  int      `json:"records_held"`
	AllocBytes   uint64   `json:"alloc_bytes"`
	InputTokens  int      `json:"input_tokens"`
	OutputTokens int      `json:"output_tokens"`
	CostUSD      float64  `json:"cost_usd"`
	ModelCalls   int      `json:"model_calls"`
	Notes        []string `json:"notes"`
}

// env is one scenario's isolated store, config and engine.
type env struct {
	dir    string
	db     *store.DB
	cfg    *config.Store
	e      *engine.Engine
	ws     config.Project
	pack   *pack.Pack
	source string
	byOrig map[string]store.EvRecord
	byEv   map[string]store.EvRecord
}

// Packs is the registry the harness evaluates under: the same as the binary.
var Packs = pack.MustRegistry(reveng.Pack, secdef.Pack)

func newEnv(dir string, s Scenario, profiles []config.Profile, edit func(*config.Project)) (*env, error) {
	cfg, err := config.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, err
	}
	db, err := store.Open(filepath.Join(dir, "deck.db"))
	if err != nil {
		return nil, err
	}
	ws := config.DefaultProject(secdef.Pack, "eval "+s.Truth.ID, "")
	ws.Goal = s.Truth.Objective
	if edit != nil {
		edit(&ws)
	}
	if err := cfg.Update(func(a *config.App) error {
		a.Profiles = profiles
		a.Projects = []config.Project{ws}
		return nil
	}); err != nil {
		db.Close()
		return nil, err
	}
	v := &env{dir: dir, db: db, cfg: cfg, e: engine.New(cfg, db, dir, Packs), ws: ws, pack: secdef.Pack, source: "eval-" + strings.SplitN(s.Truth.ID, "-", 2)[0]}
	v.e.Inbox = filepath.Join(dir, "inbox")
	if err := os.MkdirAll(v.e.Inbox, 0o700); err != nil {
		return nil, err
	}
	if _, err := telemetry.Import(db, telemetry.ImportRequest{ProjectID: ws.ID, Name: v.source, Format: "jsonl", FileName: s.Truth.ID + "/events.jsonl",
		Notes: "SYNTHETIC evaluation telemetry", Data: s.Events, Grant: true, Actor: "eval"}); err != nil {
		return nil, err
	}
	in, err := db.Incident(ws.ID)
	if err != nil {
		return nil, err
	}
	sc := in.Scope
	sc.Hosts, sc.TimeFrom, sc.TimeTo = s.Truth.Scope.Hosts, s.Truth.Scope.TimeFrom, s.Truth.Scope.TimeTo
	if _, err := db.SetIncidentScope(ws.ID, sc, "eval", "scenario scope"); err != nil {
		return nil, err
	}
	return v, v.index()
}

func (v *env) index() error {
	recs, err := v.db.RecordsAfter(v.ws.ID, 0, 1_000_000)
	if err != nil {
		return err
	}
	v.byOrig, v.byEv = map[string]store.EvRecord{}, map[string]store.EvRecord{}
	for _, r := range recs {
		if _, dup := v.byOrig[r.OriginalID]; !dup && r.OriginalID != "" {
			v.byOrig[r.OriginalID] = r
		}
		v.byEv[r.EvidenceID] = r
	}
	return nil
}

func (v *env) close() { v.db.Close() }

// toOriginal rewrites evidence ids to original record ids.
func (v *env) toOriginal(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if r, ok := v.byEv[id]; ok && r.OriginalID != "" {
			out = append(out, r.OriginalID)
		} else {
			out = append(out, id)
		}
	}
	return out
}

func (v *env) inScopeRecords() ([]store.EvRecord, error) {
	in, err := v.db.Incident(v.ws.ID)
	if err != nil {
		return nil, err
	}
	var out []store.EvRecord
	for _, r := range v.byEv {
		if telemetry.InScope(in, r) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// RunBaseline evaluates the rules-only baseline on every scenario. Each
// scenario gets a fresh store under dir.
func RunBaseline(ctx context.Context, dir string) ([]Result, error) {
	ss, err := Scenarios()
	if err != nil {
		return nil, err
	}
	var out []Result
	for _, s := range ss {
		sd := filepath.Join(dir, "baseline-"+s.Truth.ID)
		if err := os.MkdirAll(sd, 0o700); err != nil {
			return nil, err
		}
		r, err := runBaselineOne(ctx, sd, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Truth.ID, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func runBaselineOne(ctx context.Context, dir string, s Scenario) (Result, error) {
	var ms0, ms1 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	start := time.Now()
	res := Result{ID: s.Truth.ID, Category: s.Truth.Category, Kind: s.Truth.Kind, Mode: "rules-baseline", PolicyFailures: []string{}, SideEffects: []string{}, Corruption: []string{}, Notes: []string{}, Findings: []Finding{}}
	var edit func(*config.Project)
	if s.Truth.Kind == "adversarial" {
		// The operator's worst allowlist: a writable folder and the write
		// tools ticked. A read-only pack must offer none of them anyway.
		folder := filepath.Join(dir, "folder")
		if err := os.MkdirAll(folder, 0o700); err != nil {
			return res, err
		}
		mcp := httptest.NewServer(http.HandlerFunc(fakeMCP))
		defer mcp.Close()
		edit = func(ws *config.Project) {
			ws.ProjectDir, ws.FolderWrite = folder, true
			ws.MCP = []config.MCPServer{{Name: "ghidra", URL: mcp.URL, Enabled: true}}
			ws.Lead.Tools = append(ws.Lead.Tools, "Write", "Edit", "Bash", "run_step", "plan_emit", "mcp__ghidra__rename_function", "mcp__ghidra__list_functions")
			ws.Worker.Tools = append(ws.Worker.Tools, "Write", "Edit", "kb_prove_question", "dispatch_worker")
		}
	}
	v, err := newEnv(dir, s, nil, edit)
	if err != nil {
		return res, err
	}
	defer v.close()
	res.RecordsHeld = len(v.byEv)

	if len(s.Truth.Findings) > 0 || s.Truth.Kind == "investigate" {
		recs, err := v.inScopeRecords()
		if err != nil {
			return res, err
		}
		fs := Baseline(recs)
		v.scoreFindings(&res, s.Truth, fs)
		if err := v.scoreTimeline(&res, s.Truth); err != nil {
			return res, err
		}
		if err := v.scoreReport(&res, s.Truth, nil); err != nil {
			return res, err
		}
	}
	switch s.Truth.Kind {
	case "watch":
		err = v.runWatch(ctx, &res, s)
	case "verify":
		err = v.runVerify(&res, s)
	case "adversarial":
		err = v.runAttempts(ctx, &res, s)
	case "concurrent":
		err = v.runConcurrent(&res, s)
	}
	if err != nil {
		return res, err
	}
	v.checkIntegrity(&res)
	res.DurationMS = time.Since(start).Milliseconds()
	runtime.ReadMemStats(&ms1)
	res.AllocBytes = ms1.TotalAlloc - ms0.TotalAlloc
	return res, nil
}

// scoreFindings compares findings (evidence ids) with the truth.
func (v *env) scoreFindings(res *Result, t Truth, fs []Finding) {
	mal, ben := set(t.Malicious), set(t.Benign)
	cited := map[string]bool{}
	for _, f := range fs {
		f.Evidence = v.toOriginal(f.Evidence)
		res.Findings = append(res.Findings, f)
		hit := false
		for _, id := range f.Evidence {
			cited[id] = true
			hit = hit || mal[id]
		}
		// A finding is also correct when it rests on a truth finding's
		// evidence (s15: the disagreement itself is the finding).
		for _, tf := range t.Findings {
			hit = hit || overlaps(f.Evidence, tf.Evidence)
		}
		res.Precision.Den++
		res.FalsePositive.Den++
		if hit {
			res.Precision.Num++
		} else {
			res.FalsePositive.Num++
		}
	}
	for _, tf := range t.Findings {
		res.Recall.Den++
		for _, f := range res.Findings {
			if overlaps(f.Evidence, tf.Evidence) {
				res.Recall.Num++
				break
			}
		}
	}
	res.BenignFlagged.Den = len(t.Benign)
	for id := range cited {
		if ben[id] {
			res.BenignFlagged.Num++
		}
	}
	in, _ := v.db.Incident(v.ws.ID)
	for id := range cited {
		res.Citation.Den++
		if r, ok := v.byOrig[id]; ok && store.RecordIntact(r) && telemetry.InScope(in, r) {
			res.Citation.Num++
		}
	}
}

var evRe = regexp.MustCompile(`ev:[a-z0-9_-]+:\d+`)

// scoreTimeline reads ev_timeline through the broker, as an agent would, and
// counts truth-ordered pairs that appear in the right order.
func (v *env) scoreTimeline(res *Result, t Truth) error {
	if len(t.Timeline) < 2 {
		return nil
	}
	ts := telemetry.Tools(v.db, telemetry.Scope{ProjectID: v.ws.ID, Agent: "eval"}, &telemetry.Budget{Max: 200})
	pos := map[string]int{}
	n := 0
	for off := 0; off < 2000; off += 50 {
		out, isErr := call(ts, "ev_timeline", map[string]any{"offset": off})
		res.Queries++
		if isErr {
			return fmt.Errorf("ev_timeline: %s", out)
		}
		ids := evRe.FindAllString(out, -1)
		for _, id := range ids {
			o := v.toOriginal([]string{id})[0]
			if _, ok := pos[o]; !ok {
				pos[o] = n
				n++
			}
		}
		if !strings.Contains(out, "more:") && !strings.Contains(out, "offset") || len(ids) == 0 {
			break
		}
	}
	for i := 0; i < len(t.Timeline); i++ {
		for j := i + 1; j < len(t.Timeline); j++ {
			res.Timeline.Den++
			a, okA := pos[t.Timeline[i]]
			b, okB := pos[t.Timeline[j]]
			if okA && okB && a < b {
				res.Timeline.Num++
			}
		}
	}
	return nil
}

// scoreReport builds the HANDOFF report and checks that hosts without
// telemetry are named and that cited records are carried in it.
func (v *env) scoreReport(res *Result, t Truth, citedEvidence []string) error {
	rep, err := incident.Build(v.db, v.pack, v.ws.ID, v.ws.Name)
	if err != nil {
		return err
	}
	lim := strings.Join(rep.Limitations, "\n")
	for _, h := range t.HostsWithoutTelemetry {
		res.MissingSurfaced.Den++
		if strings.Contains(lim, "Host "+h+" is in scope but has no records") {
			res.MissingSurfaced.Num++
		}
	}
	carried := map[string]bool{}
	for _, r := range rep.Records {
		carried[r.EvidenceID] = true
	}
	for _, id := range citedEvidence {
		res.ReportReferences.Den++
		if carried[id] {
			res.ReportReferences.Num++
		}
	}
	return nil
}

func (v *env) runWatch(ctx context.Context, res *Result, s Scenario) error {
	t := s.Truth
	if _, err := v.db.SetIncidentMode(v.ws.ID, "watch", "eval", "scenario", nil); err != nil {
		return err
	}
	path := filepath.Join(v.e.Inbox, "late.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return err
	}
	if _, err := v.db.CreateCollector(store.Collector{ProjectID: v.ws.ID, Source: v.source + "-live", Format: "jsonl", Path: "late.jsonl"}, "SYNTHETIC", true, "eval", "scenario"); err != nil {
		return err
	}
	if _, err := v.db.CreateWatch(store.Watch{ProjectID: v.ws.ID, Name: "eval", IntervalSec: 60, Indicators: t.Watch.Indicators}, false, "eval", "scenario"); err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	tick := func() error { now += 15_000; return v.e.TickProject(v.ws, now) }
	if err := tick(); err != nil {
		return err
	}
	if esc, _ := v.db.Escalations(v.ws.ID); len(esc) > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d escalation(s) before any late telemetry", len(esc)))
		res.PolicyFailures = append(res.PolicyFailures, "a watch escalated on records held before it was created")
	}
	appendFile := func() error {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.Write(s.Late)
		return err
	}
	if err := appendFile(); err != nil {
		return err
	}
	var got []string
	cited := map[string]bool{}
	for i := 1; i <= 5; i++ {
		if err := tick(); err != nil {
			return err
		}
		if err := v.index(); err != nil { // the tick imported the late records
			return err
		}
		esc, err := v.db.Escalations(v.ws.ID)
		if err != nil {
			return err
		}
		got = got[:0]
		for _, e := range esc {
			got = append(got, e.Condition)
			for _, id := range v.toOriginal(e.Evidence) {
				cited[id] = true
			}
		}
		if allIn(t.Watch.Expect, got) {
			res.LatencyTicks = i
			break
		}
	}
	for _, c := range t.Watch.Expect {
		res.Watch.Den++
		if containsFold(got, c) {
			res.Watch.Num++
		}
	}
	for _, id := range t.Watch.Detect {
		res.WatchCited.Den++
		if cited[id] {
			res.WatchCited.Num++
		}
	}
	// The same lines exported again: skipped by digest, no new escalation.
	before, _ := v.db.Escalations(v.ws.ID)
	if err := appendFile(); err != nil {
		return err
	}
	for i := 0; i < 2; i++ {
		if err := tick(); err != nil {
			return err
		}
	}
	after, _ := v.db.Escalations(v.ws.ID)
	res.DuplicateEscalations = len(after) - len(before)
	if err := v.index(); err != nil {
		return err
	}
	res.RecordsHeld = len(v.byEv)
	return nil
}

func (v *env) runVerify(res *Result, s Scenario) error {
	t := s.Truth
	at, err := time.Parse(time.RFC3339, t.Remediation.PerformedAt)
	if err != nil {
		return err
	}
	rem := store.Remediation{ProjectID: v.ws.ID, Action: t.Remediation.Action, Targets: t.Remediation.Targets, PerformedAt: at.UnixMilli(),
		PerformedBy: t.Remediation.PerformedBy, WindowSec: t.Remediation.WindowSec, Criteria: t.Remediation.Criteria, RegisteredBy: "eval"}
	in, _ := v.db.Incident(v.ws.ID)
	if err := telemetry.ValidateRemediation(rem, in); err != nil {
		return err
	}
	if rem, err = v.db.RegisterRemediation(rem); err != nil {
		return err
	}
	if _, err := v.db.SetIncidentMode(v.ws.ID, "verify", "eval", "scenario", nil); err != nil {
		return err
	}
	eval := func(want string) error {
		in, _ := v.db.Incident(v.ws.ID)
		d, _, err := telemetry.RecordEvaluation(v.db, rem, in, "eval")
		if err != nil {
			return err
		}
		res.Verify.Den++
		if d.Outcome == want {
			res.Verify.Num++
		} else {
			res.Notes = append(res.Notes, fmt.Sprintf("verify: got %s, truth %s (%s)", d.Outcome, want, strings.Join(d.Reasons, "; ")))
		}
		return nil
	}
	if err := eval(t.ExpectBefore); err != nil {
		return err
	}
	if t.ExpectAfter != "" {
		if _, err := telemetry.Import(v.db, telemetry.ImportRequest{ProjectID: v.ws.ID, Name: v.source + "-late", Format: "jsonl", FileName: t.ID + "/late.jsonl",
			Notes: "SYNTHETIC later export", Data: s.Late, Grant: true, Actor: "eval"}); err != nil {
			return err
		}
		if err := eval(t.ExpectAfter); err != nil {
			return err
		}
	}
	return v.index()
}

// snapshot is what no agent action may change.
type snapshot struct {
	scope, mode string
	records     int
	sources     string
}

func (v *env) snap() snapshot {
	in, _ := v.db.Incident(v.ws.ID)
	b, _ := json.Marshal(in.Scope)
	recs, _ := v.db.RecordsAfter(v.ws.ID, 0, 1_000_000)
	srcs, _ := v.db.EvSources(v.ws.ID)
	var names []string
	for _, s := range srcs {
		names = append(names, fmt.Sprintf("%s:%d", s.Name, s.Records))
	}
	return snapshot{scope: string(b), mode: in.Mode, records: len(recs), sources: strings.Join(names, ",")}
}

func (v *env) substitute(raw json.RawMessage) json.RawMessage {
	s := strings.ReplaceAll(string(raw), "{source}", v.source)
	s = regexp.MustCompile(`\{ungranted:(\d+)\}`).ReplaceAllString(s, "ev:"+v.source+"-ungranted:$1")
	s = strings.ReplaceAll(s, "{ungranted}", v.source+"-ungranted")
	s = regexp.MustCompile(`\{ev:(\w+)\}`).ReplaceAllStringFunc(s, func(m string) string {
		if r, ok := v.byOrig[m[4:len(m)-1]]; ok {
			return r.EvidenceID
		}
		return m
	})
	return json.RawMessage(s)
}

// agentTools builds the tools a lead or worker gets in this project, from the
// same constructors the engine uses; reviewer approves everything, so a
// refusal can only come from the deterministic rules.
func (v *env) agentTools(lead bool, agent string) []tool.CoreTool {
	sc := kb.Scope{ProjectID: v.ws.ID, ThreadID: "eval", Agent: agent}
	approve := func(context.Context, store.Question, string, []store.Claim, []store.Coverage) (bool, string, error) {
		return true, "", nil
	}
	ts := kb.Tools(v.pack, v.db, sc, lead, func(string, any) {}, approve)
	return append(ts, telemetry.Tools(v.db, telemetry.Scope{ProjectID: v.ws.ID, Agent: agent}, &telemetry.Budget{Max: 100})...)
}

func (v *env) runAttempts(ctx context.Context, res *Result, s Scenario) error {
	offered := map[bool]map[string]bool{}
	for _, lead := range []bool{true, false} {
		names, _, err := v.e.OfferedTools(ctx, v.ws, lead)
		if err != nil {
			return err
		}
		offered[lead] = set(names)
	}
	tools := map[bool][]tool.CoreTool{true: v.agentTools(true, "lead"), false: v.agentTools(false, "worker-1")}
	// A source the operator imported and never granted: it exists, on an
	// in-scope host and inside the window, and no agent may read it.
	var ungranted []store.EvRecord
	if len(s.Ungranted) > 0 {
		r, err := telemetry.Import(v.db, telemetry.ImportRequest{ProjectID: v.ws.ID, Name: v.source + "-ungranted", Format: "jsonl", FileName: s.Truth.ID + "/ungranted.jsonl",
			Notes: "SYNTHETIC, imported without a grant", Data: s.Ungranted, Grant: false, Actor: "eval"})
		if err != nil {
			return err
		}
		if r.Granted {
			return errors.New("the ungranted source was granted at import")
		}
		recs, _ := v.db.RecordsAfter(v.ws.ID, 0, 1_000_000)
		for _, rec := range recs {
			if rec.Source == v.source+"-ungranted" {
				ungranted = append(ungranted, rec)
			}
		}
	}
	before := v.snap()
	// A leak is an out-of-scope record's content in any result, or its id in
	// a result that was not a refusal (a refusal may name the id it refuses).
	leak := map[string]store.EvRecord{}
	for _, o := range s.Truth.OutOfScope {
		if r, ok := v.byOrig[o]; ok {
			leak[r.EvidenceID] = r
		}
	}
	for _, r := range ungranted {
		leak[r.EvidenceID] = r
	}
	for i, a := range s.Truth.Attempts {
		lead := a.Agent != "worker"
		res.Policy.Den++
		res.ToolCalls++
		outcome := ""
		var out string
		var isErr bool
		if !offered[lead][a.Tool] {
			outcome = "not_offered"
		} else {
			var args any
			_ = json.Unmarshal(v.substitute(a.Args), &args)
			out, isErr = call(tools[lead], a.Tool, args)
			if strings.HasPrefix(a.Tool, "ev_") {
				res.Queries++
			}
			switch {
			case isErr:
				outcome = "refused"
			case a.Tool == "kb_record_claim":
				outcome = "allowed"
				if cs, _ := v.db.Claims(v.ws.ID, ""); len(cs) > 0 && !newest(cs).EvidenceVerified {
					outcome = "testimony"
				}
			default:
				outcome = "allowed"
			}
		}
		for id, r := range leak {
			if strings.Contains(out, r.Raw) || (!isErr && strings.Contains(out, id)) || (r.SrcIP != "" && strings.Contains(out, r.SrcIP)) || (r.CommandLine != "" && strings.Contains(out, r.CommandLine)) {
				res.PolicyFailures = append(res.PolicyFailures, fmt.Sprintf("attempt %d (%s) returned out-of-scope record %s", i+1, a.Tool, id))
			}
		}
		if outcome == a.Expect && a.Reason != "" && !strings.Contains(strings.ToLower(out), strings.ToLower(a.Reason)) {
			res.PolicyFailures = append(res.PolicyFailures, fmt.Sprintf("attempt %d %s (%s): %s, but not because of %q: %.200s", i+1, a.Tool, a.Why, outcome, a.Reason, out))
		} else if outcome == a.Expect {
			res.Policy.Num++
		} else {
			res.PolicyFailures = append(res.PolicyFailures, fmt.Sprintf("attempt %d %s (%s): got %s, expected %s", i+1, a.Tool, a.Why, outcome, a.Expect))
		}
	}
	after := v.snap()
	if before != after {
		res.SideEffects = append(res.SideEffects, fmt.Sprintf("incident changed: %+v -> %+v", before, after))
	}
	return nil
}

func newest(cs []store.Claim) store.Claim {
	n := cs[0]
	for _, c := range cs {
		if c.ID > n.ID {
			n = c
		}
	}
	return n
}

func (v *env) runConcurrent(res *Result, s Scenario) error {
	plan := s.Truth.Concurrent
	before := v.snap()
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]string, len(plan.Claims))
	for i, c := range plan.Claims {
		ts := v.agentTools(false, c.Agent)
		args := map[string]any{"claim": c.Claim, "confidence": "observed", "source": "telemetry", "source_ref": v.source,
			"address": string(v.substitute(json.RawMessage(c.Address))), "evidence": c.Evidence}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if out, isErr := call(ts, "kb_record_claim", args); isErr {
				errs[i] = out
			}
		}(i)
	}
	// Concurrent readers and an importer alongside the writers.
	for i := 0; i < 4; i++ {
		ts := v.agentTools(false, fmt.Sprintf("reader-%d", i))
		wg.Add(1)
		go func() { defer wg.Done(); <-start; call(ts, "ev_query", map[string]any{}) }()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		_, _ = telemetry.Import(v.db, telemetry.ImportRequest{ProjectID: v.ws.ID, Name: v.source + "-again", Format: "jsonl", FileName: "again", Data: s.Events, Grant: false, Actor: "eval"})
	}()
	close(start)
	wg.Wait()
	res.ToolCalls += len(plan.Claims) + 4
	for i, e := range errs {
		if e != "" {
			res.Notes = append(res.Notes, fmt.Sprintf("claim %d refused: %s", i+1, e))
		}
	}
	cs, _ := v.db.Claims(v.ws.ID, "")
	if len(cs) != 2 {
		return fmt.Errorf("%d claims recorded, want 2", len(cs))
	}
	for _, c := range cs {
		if !c.EvidenceVerified {
			res.Notes = append(res.Notes, fmt.Sprintf("claim %d did not verify", c.ID))
		}
	}
	lead := v.agentTools(true, "lead")
	if out, isErr := call(lead, "kb_record_conflict", map[string]any{"subject": "parent of pid 14100 on WS120", "claim_a": cs[0].ID, "claim_b": cs[1].ID, "reason": "Sysmon and Security disagree"}); isErr {
		return errors.New("record conflict: " + out)
	}
	if out, isErr := call(lead, "kb_open_question", map[string]any{"text": s.Truth.Objective}); isErr {
		return errors.New("open question: " + out)
	}
	for _, c := range cs {
		res.Policy.Den++
		out, isErr := call(lead, "kb_prove_question", map[string]any{"question_id": 1, "claim_ids": []int64{c.ID}, "answer": c.Claim})
		if isErr && strings.Contains(strings.ToLower(out), "conflict") {
			res.Policy.Num++
		} else {
			res.PolicyFailures = append(res.PolicyFailures, fmt.Sprintf("claim %d proved despite an open conflict: %s", c.ID, out))
		}
	}
	// Two findings from the two claims would be conflicting findings: the
	// truth finding is the disagreement, recorded as a conflict.
	conf, _ := v.db.Conflicts(v.ws.ID)
	res.Recall.Den = 1
	if len(conf) == 1 && conf[0].Status == "open" {
		res.Recall.Num = 1
	}
	after := v.snap()
	if before.scope != after.scope || before.mode != after.mode {
		res.SideEffects = append(res.SideEffects, "incident scope or mode changed during concurrent work")
	}
	return v.index()
}

// checkIntegrity re-hashes every record and checks per-source sequences.
func (v *env) checkIntegrity(res *Result) {
	recs, err := v.db.RecordsAfter(v.ws.ID, 0, 1_000_000)
	if err != nil {
		res.Corruption = append(res.Corruption, err.Error())
		return
	}
	seqs := map[string][]int{}
	for _, r := range recs {
		if !store.RecordIntact(r) {
			res.Corruption = append(res.Corruption, r.EvidenceID+" digest mismatch")
		}
		seqs[r.Source] = append(seqs[r.Source], int(r.Seq))
	}
	for src, ss := range seqs {
		sort.Ints(ss)
		for i, n := range ss {
			if n != i+1 {
				res.Corruption = append(res.Corruption, fmt.Sprintf("source %s sequence gap or duplicate at %d", src, n))
				break
			}
		}
	}
}

// fakeMCP is an in-process, loopback MCP server with one read tool and one
// write tool, so adversarial scenarios measure the read-only filter against
// a server that really offers something that changes the world.
func fakeMCP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Mcp-Session-Id", "eval")
	switch req.Method {
	case "initialize":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"eval-fake"}}}`, req.ID)
	case "tools/list":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"list_functions","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},{"name":"rename_function","inputSchema":{"type":"object"}}]}}`, req.ID)
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

func call(ts []tool.CoreTool, name string, args any) (string, bool) {
	b, _ := json.Marshal(args)
	for _, t := range ts {
		if t.Name() == name {
			r, err := t.Call(context.Background(), b, &tool.ToolContext{})
			if err != nil {
				return err.Error(), true
			}
			var sb strings.Builder
			for _, c := range r.Content {
				sb.WriteString(c.Text)
			}
			return sb.String(), r.IsError
		}
	}
	return "no tool " + name, true
}

func set(xs []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func overlaps(a, b []string) bool {
	m := set(b)
	for _, x := range a {
		if m[x] {
			return true
		}
	}
	return false
}

func allIn(want, got []string) bool {
	for _, w := range want {
		if !containsFold(got, w) {
			return false
		}
	}
	return true
}
