// Package pack is the domain contract: the vocabulary a specialty supplies to
// the core.
//
// The core owns mechanisms — the proof rule, attestation against recorded tool
// output, the verifier, the executor, the examination ledger's semantics, the
// budget and the breaker. A pack owns nouns: what a claim's provenance can be,
// what an examination can conclude, the scale an assessment is rated on, the
// voice of each role, the tools a role may hold, and the standing
// authorization.
//
// A pack is data. The only behaviour it supplies is tool-name resolution
// (Resolve), and the default is the mcp__<server>__<tool> convention.
//
// The core tests flags, not vocabulary. A claim kind whose text cannot prove
// anything is marked ProofCapable=false by its pack, and CheckProof refuses it
// without knowing what it is called.
package pack

import (
	"fmt"
	"strings"
)

// Lane is one of the three ways the harness works a project. A pack's imports
// apply per lane: capability can grow in the lanes that act on the world while
// the lane that decides what is proven stays fixed.
type Lane string

const (
	LaneStatic    Lane = "static"
	LaneDynamic   Lane = "dynamic"
	LaneExecution Lane = "execution"
)

// Lanes is every lane, in the order the harness runs them.
var Lanes = []Lane{LaneStatic, LaneDynamic, LaneExecution}

// Provenance is one way a claim can be reached.
type Provenance struct {
	ID    string `json:"id"`    // stored verbatim on the claim
	Label string `json:"label"` // shown in the UI; defaults to ID
	// Description is the one-line meaning used when a tool schema lists the
	// vocabulary ("source: decompiler | disassembly | …").
	Description string `json:"description,omitempty"`
	// ProofCapable marks provenance that may close a question. Text the
	// artifact's author wrote is evidence, never proof: a pack says so here.
	ProofCapable bool `json:"proof_capable"`
	// RequiresArtifact means an observed claim must carry an attached artifact
	// (a stored file, recorded probe output, or a hash). Phase 3 enforces it.
	RequiresArtifact bool `json:"requires_artifact"`
	// RequiresAddress means the claim must carry a locator.
	RequiresAddress bool `json:"requires_address"`
	// RequiresSource means the claim must name the artifact it is about
	// (a binary hash, document id, log id): the source dimension of
	// independence is only computable when the claim says what it observed.
	RequiresSource bool `json:"requires_source"`
	// RequiresRecord means an observed claim's evidence must be a selection
	// from the evidence record its locator names: an imported original event,
	// re-hashed against its stored SHA-256 at every check. Recorded tool
	// output alone does not verify such a claim, because tool output is a
	// rendering of the record; the record is the original.
	RequiresRecord bool `json:"requires_record"`
	// DirectAllowed means the claim may be recorded observed. A provenance
	// reached by reasoning is inferred at best.
	DirectAllowed bool `json:"direct_allowed"`
	// ProofRefusal is the pack's own sentence for why this provenance cannot
	// prove a question. Empty falls back to a generic refusal.
	ProofRefusal string `json:"proof_refusal,omitempty"`
}

// Outcome is one entry an examination can carry.
type Outcome struct {
	ID           string `json:"id"`
	Label        string `json:"label"`
	Description  string `json:"description,omitempty"`
	NoteRequired bool   `json:"note_required"` // an unexplained negative is worth nothing
}

// Assessment is the pack's ordered scale and its verification threshold.
type Assessment struct {
	Levels          []string `json:"levels"`           // ordered, least to most
	MinimumVerified int      `json:"minimum_verified"` // 0 = no threshold; otherwise a 1-based level
}

// ArtifactKind names what the pack examines.
type ArtifactKind struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Prompts is the pack's voice per role. These are the editable defaults the UI
// offers as "Reset to default"; an operator may override any of them.
type Prompts struct {
	Lead    string
	Worker  string
	Dynamic string
	Planner string
	Vector  string
	Micro   string // small-context discipline appended in micro mode
	// Reviewer replaces the proof reviewer's system prompt. Empty keeps the
	// engine's, which is written for reverse engineering. The reply format
	// is the engine's contract and must be kept: a JSON object with
	// "parts", "unsupported" and "coverage".
	Reviewer string
}

// Tools is the pack's tool vocabulary.
type Tools struct {
	Catalog []string            // every tool the pack knows
	Read    []string            // read-only tools
	Write   []string            // tools that change the artifact
	Micro   []string            // subset of Read for single-read workers
	Roles   map[string][]string // "lead", "worker", "dynamic" → allowlist
}

// Import pulls a pack's vocabulary into the importing pack, optionally
// restricted to lanes. An empty Lanes list means every lane.
//
// Skip and Remap resolve a conflict instead of failing on it:
//
//   - Skip drops a definition the importer already has, or does not want.
//   - Remap renames one, so both definitions coexist under different ids.
//
// Both are explicit statements in the pack definition: a conflict is settled
// by an author, not by load order.
//
// The importing pack keeps its own frame regardless: assessment, prompts and
// authorization never merge, because a scale has one ordering, a prompt has one
// voice, and an authorization has one policy.
type Import struct {
	Pack  *Pack
	Lanes []Lane
	Skip  []string          // ids not taken from this import (and its imports)
	Remap map[string]string // ids taken from this import under another name
}

func (i Import) applies(lane Lane) bool {
	if len(i.Lanes) == 0 {
		return true
	}
	for _, l := range i.Lanes {
		if l == lane {
			return true
		}
	}
	return false
}

// Server is an MCP server a pack expects a project to have configured.
type Server struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Disabled leaves the server configured but off. The zero value is
	// enabled: a declared default is meant to be used.
	Disabled bool `json:"disabled,omitempty"`
}

// Pack is one specialty's complete vocabulary.
type Pack struct {
	ID          string
	Name        string
	Description string

	Servers    []Server
	Artifacts  []ArtifactKind
	Provenance []Provenance
	Outcomes   []Outcome
	Assessment Assessment
	Prompts    Prompts
	Tools      Tools

	// Authorization is the standing scope, verbatim, that every dynamic plan
	// must stay inside.
	Authorization string
	// Methodology is appended to every agent's system prompt. It is not
	// editable in the UI because the tools' rules depend on it.
	Methodology string
	// DisclosureLabel is the pack's word for an assertion: what the operator
	// calls the object the core calls Assertion. Empty means "Assertion".
	DisclosureLabel string `json:"disclosure_label,omitempty"`
	// AssertionStatuses is the pack's disclosure lifecycle, in order. Empty
	// means the pack has no disclosure process: the UI shows none rather
	// than inventing one.
	AssertionStatuses []string `json:"assertion_statuses,omitempty"`
	// LocatorHint explains the claim's locator field in the tool schema.
	LocatorHint string

	// Lanes are the lanes a project on this pack may run. Empty means every
	// lane. The engine and the API refuse a thread, plan or execution in a
	// lane the pack does not list: the dynamic and execution lanes carry a
	// shell (run_step, the plan courier), and a pack that must never act on
	// the world says so here rather than trusting a prompt.
	Lanes []Lane `json:"lanes,omitempty"`
	// ReadOnly limits every agent to tools that change nothing outside the
	// knowledge base: the engine drops any tool whose IsReadOnly is false
	// (folder Write/Edit, MCP tools not annotated read-only) before the
	// allowlist is applied, and ignores the project's FolderWrite.
	ReadOnly bool `json:"read_only,omitempty"`
	// DataPolicy is the data policy a new project from this pack starts
	// with ("local_only" or empty). The operator can change it per project;
	// the default decides what happens when nobody thinks about it.
	DataPolicy string `json:"data_policy,omitempty"`

	// Resolve maps a connected server's tool to the name the harness exposes.
	// Nil means the mcp__<server>__<tool> convention.
	Resolve func(server, tool string) (string, bool)

	Imports []Import
}

// AllowsLane reports whether a project on this pack may run in lane l.
func (p *Pack) AllowsLane(l Lane) bool {
	if len(p.Lanes) == 0 {
		return true
	}
	for _, x := range p.Lanes {
		if x == l {
			return true
		}
	}
	return false
}

// LaneError is the refusal for a lane the pack does not permit.
func (p *Pack) LaneError(l Lane) error {
	if p.AllowsLane(l) {
		return nil
	}
	names := make([]string, len(p.Lanes))
	for i, x := range p.Lanes {
		names[i] = string(x)
	}
	return fmt.Errorf("pack %q does not permit the %s lane (it permits: %s)", p.ID, l, strings.Join(names, ", "))
}

// ToolName is the name this pack exposes for a server's tool.
func (p *Pack) ToolName(server, tool string) string {
	if p != nil && p.Resolve != nil {
		if name, ok := p.Resolve(server, tool); ok {
			return name
		}
	}
	return "mcp__" + server + "__" + tool
}

// ServerWildcard marks the server position in a tool declaration. A pack does
// not know what a project calls its servers.
const ServerWildcard = "mcp__*__"

// Expand resolves tool declarations against server names:
// "mcp__*__get_disassembly" becomes "mcp__ghidra__get_disassembly" for each
// server. A declaration with no wildcard passes through; a wildcard declaration
// with no servers resolves to nothing, because it names a tool no configured
// server offers.
func Expand(decls, servers []string) []string {
	out := make([]string, 0, len(decls))
	seen := map[string]bool{}
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	for _, d := range decls {
		if !strings.Contains(d, ServerWildcard) {
			add(d)
			continue
		}
		for _, s := range servers {
			add(strings.Replace(d, ServerWildcard, "mcp__"+s+"__", 1))
		}
	}
	return out
}

// Source finds a provenance entry by ID.
func (p *Pack) Source(id string) (Provenance, bool) {
	for _, s := range p.Provenance {
		if s.ID == id {
			return s, true
		}
	}
	return Provenance{}, false
}

// SourceIDs lists the provenance IDs in declaration order.
func (p *Pack) SourceIDs() []string {
	out := make([]string, 0, len(p.Provenance))
	for _, s := range p.Provenance {
		out = append(out, s.ID)
	}
	return out
}

// SourceLine renders the vocabulary for a tool schema: "decompiler | …".
func (p *Pack) SourceLine() string {
	parts := make([]string, 0, len(p.Provenance))
	for _, s := range p.Provenance {
		if s.Description != "" {
			parts = append(parts, s.ID+" ("+s.Description+")")
		} else {
			parts = append(parts, s.ID)
		}
	}
	return strings.Join(parts, " | ")
}

// LocatorLine renders the locator requirement, naming the provenances that
// demand one. Empty when the pack needs no locator.
func (p *Pack) LocatorLine() string {
	if strings.TrimSpace(p.LocatorHint) == "" {
		return ""
	}
	var need []string
	for _, s := range p.Provenance {
		if s.RequiresAddress {
			need = append(need, s.ID)
		}
	}
	if len(need) == 0 {
		return p.LocatorHint
	}
	return p.LocatorHint + " (required for " + strings.Join(need, ", ") + " facts)"
}

// Outcome finds an outcome entry by ID.
func (p *Pack) Outcome(id string) (Outcome, bool) {
	for _, o := range p.Outcomes {
		if o.ID == id {
			return o, true
		}
	}
	return Outcome{}, false
}

// OutcomeIDs lists the outcome IDs in declaration order.
func (p *Pack) OutcomeIDs() []string {
	out := make([]string, 0, len(p.Outcomes))
	for _, o := range p.Outcomes {
		out = append(out, o.ID)
	}
	return out
}

// OutcomeLine renders the vocabulary for a tool schema: "examined (…) | …".
func (p *Pack) OutcomeLine() string {
	parts := make([]string, 0, len(p.Outcomes))
	for _, o := range p.Outcomes {
		if o.Description != "" {
			parts = append(parts, o.ID+" ("+o.Description+")")
		} else {
			parts = append(parts, o.ID)
		}
	}
	return strings.Join(parts, " | ")
}

// Registry holds the packs this binary was built with.
type Registry struct {
	packs     map[string]*Pack
	order     []string
	defaultID string
}

// NewRegistry validates and registers packs. The first is the default, used
// when a project has not chosen one.
func NewRegistry(ps ...*Pack) (*Registry, error) {
	if len(ps) == 0 {
		return nil, fmt.Errorf("pack: at least one pack is required")
	}
	r := &Registry{packs: map[string]*Pack{}}
	for _, p := range ps {
		if p == nil {
			return nil, fmt.Errorf("pack: nil pack")
		}
		if err := validate(p); err != nil {
			return nil, fmt.Errorf("pack %q: %w", p.ID, err)
		}
		if _, dup := r.packs[p.ID]; dup {
			return nil, fmt.Errorf("pack: duplicate id %q", p.ID)
		}
		r.packs[p.ID] = p
		r.order = append(r.order, p.ID)
	}
	r.defaultID = r.order[0]
	for _, p := range ps {
		for _, im := range p.Imports {
			if im.Pack == nil {
				return nil, fmt.Errorf("pack %q: import with no pack", p.ID)
			}
			if im.Pack.ID == p.ID {
				return nil, fmt.Errorf("pack %q imports itself", p.ID)
			}
			if _, ok := r.packs[im.Pack.ID]; !ok {
				return nil, fmt.Errorf("pack %q imports %q, which is not registered; registered: %s", p.ID, im.Pack.ID, strings.Join(r.order, ", "))
			}
			for _, l := range im.Lanes {
				if !validLane(l) {
					return nil, fmt.Errorf("pack %q imports %q for unknown lane %q", p.ID, im.Pack.ID, l)
				}
			}
		}
	}
	// Resolve every pack for every lane up front: cycles and conflicting
	// definitions are startup errors, not surprises at the first run.
	for _, p := range ps {
		for _, lane := range Lanes {
			if _, err := r.Resolve(p.ID, lane); err != nil {
				return nil, err
			}
		}
	}
	return r, nil
}

// MustRegistry is NewRegistry for callers that cannot fail at startup.
func MustRegistry(ps ...*Pack) *Registry {
	r, err := NewRegistry(ps...)
	if err != nil {
		panic(err)
	}
	return r
}

// IDs lists the registered pack IDs in registration order.
func (r *Registry) IDs() []string {
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

// Default is the pack used when a project has not chosen one.
func (r *Registry) Default() *Pack {
	return r.packs[r.defaultID]
}

// Get finds a pack by ID. An empty ID means the default pack.
func (r *Registry) Get(id string) (*Pack, error) {
	if id == "" {
		id = r.defaultID
	}
	p, ok := r.packs[id]
	if !ok {
		return nil, fmt.Errorf("unknown pack %q; registered: %s", id, strings.Join(r.order, ", "))
	}
	return p, nil
}

// Resolve returns the flattened pack for one lane: the owning pack's frame with
// its imports' vocabulary merged in. The owner keeps its assessment, prompts
// and authorization; provenance, outcomes, artifacts, tools and methodology
// merge.
func (r *Registry) Resolve(id string, lane Lane) (*Pack, error) {
	if !validLane(lane) {
		return nil, fmt.Errorf("unknown lane %q", lane)
	}
	base, err := r.Get(id)
	if err != nil {
		return nil, err
	}
	var order []*Pack
	visited := map[string]bool{}
	var walk func(p *Pack, path []string, t transform) error
	walk = func(p *Pack, path []string, t transform) error {
		for _, id := range path {
			if id == p.ID {
				return fmt.Errorf("pack import cycle: %s -> %s", strings.Join(path, " -> "), p.ID)
			}
		}
		if visited[p.ID] {
			return nil
		}
		visited[p.ID] = true
		order = append(order, transformPack(t, p))
		for _, im := range p.Imports {
			if !im.applies(lane) {
				continue
			}
			if err := walk(im.Pack, append(path, p.ID), t.then(im)); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(base, nil, transform{}); err != nil {
		return nil, err
	}

	out := clone(base)
	var method []string
	for i, p := range order {
		if s := strings.TrimSpace(p.Methodology); s != "" {
			method = append(method, s)
		}
		if i == 0 {
			continue
		}
		if err := merge(out, p); err != nil {
			return nil, fmt.Errorf("pack %q (%s lane): %w", base.ID, lane, err)
		}
	}
	out.Methodology = strings.Join(method, "\n\n")
	return out, nil
}

// validate checks the invariants the core relies on. Everything here would be a
// silent misbehaviour at runtime: a typo'd outcome that no examination can
// carry, a threshold outside its own scale, a tool a role can never hold.
func validate(p *Pack) error {
	var probs []string
	if strings.TrimSpace(p.ID) == "" {
		probs = append(probs, "id is required")
	}
	if strings.TrimSpace(p.Name) == "" {
		probs = append(probs, "name is required")
	}
	if len(p.Provenance) == 0 {
		probs = append(probs, "at least one provenance is required")
	}
	seenServer := map[string]bool{}
	for _, s := range p.Servers {
		if strings.TrimSpace(s.Name) == "" {
			probs = append(probs, "server name is required")
			continue
		}
		if seenServer[s.Name] {
			probs = append(probs, fmt.Sprintf("duplicate server %q", s.Name))
		}
		seenServer[s.Name] = true
		if strings.TrimSpace(s.URL) == "" {
			probs = append(probs, fmt.Sprintf("server %q needs a url", s.Name))
		}
	}
	seenProv := map[string]bool{}
	for i := range p.Provenance {
		s := &p.Provenance[i]
		if strings.TrimSpace(s.ID) == "" {
			probs = append(probs, "provenance id is required")
			continue
		}
		if seenProv[s.ID] {
			probs = append(probs, fmt.Sprintf("duplicate provenance %q", s.ID))
		}
		seenProv[s.ID] = true
		if s.Label == "" {
			s.Label = s.ID
		}
	}
	if len(p.Outcomes) == 0 {
		probs = append(probs, "at least one outcome is required")
	}
	seenOut := map[string]bool{}
	for i := range p.Outcomes {
		o := &p.Outcomes[i]
		if strings.TrimSpace(o.ID) == "" {
			probs = append(probs, "outcome id is required")
			continue
		}
		if seenOut[o.ID] {
			probs = append(probs, fmt.Sprintf("duplicate outcome %q", o.ID))
		}
		seenOut[o.ID] = true
		if o.Label == "" {
			o.Label = o.ID
		}
	}
	for _, l := range p.Lanes {
		if !validLane(l) {
			probs = append(probs, fmt.Sprintf("lanes names unknown lane %q", l))
		}
	}
	if len(p.Lanes) > 0 && !p.AllowsLane(LaneStatic) {
		// The static lane is where questions open and prove; a pack without it
		// has no way to establish anything.
		probs = append(probs, "lanes must include static")
	}
	if p.DataPolicy != "" && p.DataPolicy != "local_only" {
		probs = append(probs, fmt.Sprintf("data_policy must be empty or local_only, got %q", p.DataPolicy))
	}
	if r := p.Prompts.Reviewer; r != "" {
		// engine.judge parses these keys; a prompt that drops them makes every
		// review unparseable, which refuses every proof for a reason nobody sees.
		for _, k := range []string{`"parts"`, `"unsupported"`, `"coverage"`} {
			if !strings.Contains(r, k) {
				probs = append(probs, fmt.Sprintf("reviewer prompt must keep the reply contract: missing %s", k))
			}
		}
	}
	if n := p.Assessment.MinimumVerified; n < 0 || n > len(p.Assessment.Levels) {
		probs = append(probs, fmt.Sprintf("minimum_verified %d is outside the %d-level scale", n, len(p.Assessment.Levels)))
	}
	catalog := map[string]bool{}
	for _, name := range p.Tools.Catalog {
		if strings.TrimSpace(name) == "" {
			probs = append(probs, "tool catalog contains an empty name")
			continue
		}
		if catalog[name] {
			probs = append(probs, fmt.Sprintf("duplicate tool %q in catalog", name))
		}
		catalog[name] = true
	}
	checkList := func(what string, names []string) {
		for _, n := range names {
			if !catalog[n] {
				probs = append(probs, fmt.Sprintf("%s names %q, which is not in the catalog", what, n))
			}
		}
	}
	checkList("tools.read", p.Tools.Read)
	checkList("tools.write", p.Tools.Write)
	checkList("tools.micro", p.Tools.Micro)
	for role, names := range p.Tools.Roles {
		checkList("tools.roles["+role+"]", names)
	}
	if len(probs) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(probs, "; "))
}

func validLane(l Lane) bool {
	for _, x := range Lanes {
		if x == l {
			return true
		}
	}
	return false
}

// transform is the Skip/Remap statement accumulated along an import path. It
// applies to the definitions the path contributes, keyed by id.
type transform struct {
	skip  map[string]bool
	remap map[string]string
}

func (t transform) empty() bool { return len(t.skip) == 0 && len(t.remap) == 0 }

// then layers an import's statement onto the path's. Outer statements apply
// first, so a remap outside an import's own remap is visible to it.
func (t transform) then(im Import) transform {
	if len(im.Skip) == 0 && len(im.Remap) == 0 {
		return t
	}
	out := transform{skip: map[string]bool{}, remap: map[string]string{}}
	for k, v := range t.skip {
		out.skip[k] = v
	}
	for k, v := range t.remap {
		out.remap[k] = v
	}
	for _, id := range im.Skip {
		out.skip[id] = true
	}
	for from, to := range im.Remap {
		out.remap[from] = to
	}
	return out
}

func (t transform) id(id string) (string, bool) {
	if t.skip[id] {
		return "", false
	}
	if to, ok := t.remap[id]; ok {
		return to, true
	}
	return id, true
}

// transformPack is the pack as this path contributes it: definitions dropped
// or renamed per the import statement. Tools are names, not ids, and the
// pack's methodology is its own text, so neither is touched.
func transformPack(t transform, p *Pack) *Pack {
	if t.empty() {
		return p
	}
	out := clone(p)
	out.Provenance = nil
	for _, s := range p.Provenance {
		id, ok := t.id(s.ID)
		if !ok {
			continue
		}
		s.ID = id
		out.Provenance = append(out.Provenance, s)
	}
	out.Outcomes = nil
	for _, o := range p.Outcomes {
		id, ok := t.id(o.ID)
		if !ok {
			continue
		}
		o.ID = id
		out.Outcomes = append(out.Outcomes, o)
	}
	out.Artifacts = nil
	for _, a := range p.Artifacts {
		id, ok := t.id(a.ID)
		if !ok {
			continue
		}
		a.ID = id
		out.Artifacts = append(out.Artifacts, a)
	}
	return out
}

func clone(p *Pack) *Pack {
	out := *p
	out.Artifacts = append([]ArtifactKind(nil), p.Artifacts...)
	out.Provenance = append([]Provenance(nil), p.Provenance...)
	out.Outcomes = append([]Outcome(nil), p.Outcomes...)
	out.Assessment.Levels = append([]string(nil), p.Assessment.Levels...)
	out.Tools = p.Tools.clone()
	out.Lanes = append([]Lane(nil), p.Lanes...)
	out.Imports = nil
	return &out
}

func (t Tools) clone() Tools {
	out := Tools{
		Catalog: append([]string(nil), t.Catalog...),
		Read:    append([]string(nil), t.Read...),
		Write:   append([]string(nil), t.Write...),
		Micro:   append([]string(nil), t.Micro...),
	}
	if t.Roles != nil {
		out.Roles = map[string][]string{}
		for k, v := range t.Roles {
			out.Roles[k] = append([]string(nil), v...)
		}
	}
	return out
}

// merge unions src's vocabulary into dst. A definition that disagrees is an
// error, not last-wins: taking one pack's ProofCapable over another's would
// change what can be proven without anyone saying so.
func merge(dst, src *Pack) error {
	for _, s := range src.Provenance {
		i := indexProv(dst.Provenance, s.ID)
		if i < 0 {
			dst.Provenance = append(dst.Provenance, s)
			continue
		}
		d := dst.Provenance[i]
		if d.ProofCapable != s.ProofCapable || d.RequiresArtifact != s.RequiresArtifact || d.RequiresAddress != s.RequiresAddress || d.RequiresSource != s.RequiresSource || d.RequiresRecord != s.RequiresRecord || d.DirectAllowed != s.DirectAllowed {
			return fmt.Errorf("provenance %q is defined differently by %q and %q (proof_capable %v/%v, requires_artifact %v/%v, requires_address %v/%v, requires_source %v/%v, requires_record %v/%v, direct_allowed %v/%v)",
				s.ID, dst.ID, src.ID, d.ProofCapable, s.ProofCapable, d.RequiresArtifact, s.RequiresArtifact, d.RequiresAddress, s.RequiresAddress, d.RequiresSource, s.RequiresSource, d.RequiresRecord, s.RequiresRecord, d.DirectAllowed, s.DirectAllowed)
		}
	}
	for _, o := range src.Outcomes {
		i := indexOutcome(dst.Outcomes, o.ID)
		if i < 0 {
			dst.Outcomes = append(dst.Outcomes, o)
			continue
		}
		if dst.Outcomes[i].NoteRequired != o.NoteRequired {
			return fmt.Errorf("outcome %q is defined differently by %q and %q (note_required %v/%v)",
				o.ID, dst.ID, src.ID, dst.Outcomes[i].NoteRequired, o.NoteRequired)
		}
	}
	for _, a := range src.Artifacts {
		i := indexArtifact(dst.Artifacts, a.ID)
		if i < 0 {
			dst.Artifacts = append(dst.Artifacts, a)
			continue
		}
		if dst.Artifacts[i].Label != a.Label {
			return fmt.Errorf("artifact %q is defined differently by %q and %q (%q/%q)", a.ID, dst.ID, src.ID, dst.Artifacts[i].Label, a.Label)
		}
	}
	dst.Tools.Catalog = union(dst.Tools.Catalog, src.Tools.Catalog)
	dst.Tools.Read = union(dst.Tools.Read, src.Tools.Read)
	dst.Tools.Write = union(dst.Tools.Write, src.Tools.Write)
	dst.Tools.Micro = union(dst.Tools.Micro, src.Tools.Micro)
	return nil
}

func union(dst, src []string) []string {
	seen := map[string]bool{}
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range src {
		if !seen[s] {
			seen[s] = true
			dst = append(dst, s)
		}
	}
	return dst
}

func indexProv(xs []Provenance, id string) int {
	for i, x := range xs {
		if x.ID == id {
			return i
		}
	}
	return -1
}

func indexOutcome(xs []Outcome, id string) int {
	for i, x := range xs {
		if x.ID == id {
			return i
		}
	}
	return -1
}

func indexArtifact(xs []ArtifactKind, id string) int {
	for i, x := range xs {
		if x.ID == id {
			return i
		}
	}
	return -1
}
