package pack

import (
	"strings"
	"testing"
)

// base is a minimal valid pack. Each test breaks exactly one thing.
func base(id string) *Pack {
	return &Pack{
		ID:         id,
		Name:       id,
		Provenance: []Provenance{{ID: "quote", Label: "Quote", ProofCapable: true, DirectAllowed: true}},
		Outcomes:   []Outcome{{ID: "read", Label: "Read"}},
	}
}

func TestRegistryRejectsBrokenPacks(t *testing.T) {
	cases := []struct {
		name string
		ps   []*Pack
		want string
	}{
		{"no packs", nil, "at least one pack"},
		{"empty id", []*Pack{{Name: "x", Provenance: base("x").Provenance, Outcomes: base("x").Outcomes}}, "id is required"},
		{"empty name", []*Pack{{ID: "x", Provenance: base("x").Provenance, Outcomes: base("x").Outcomes}}, "name is required"},
		{"no provenance", []*Pack{{ID: "x", Name: "x", Outcomes: base("x").Outcomes}}, "provenance is required"},
		{"no outcomes", []*Pack{{ID: "x", Name: "x", Provenance: base("x").Provenance}}, "outcome is required"},
		{"duplicate provenance", func() []*Pack {
			p := base("x")
			p.Provenance = append(p.Provenance, p.Provenance[0])
			return []*Pack{p}
		}(), "duplicate provenance"},
		{"threshold outside scale", func() []*Pack {
			p := base("x")
			p.Assessment = Assessment{Levels: []string{"low", "high"}, MinimumVerified: 3}
			return []*Pack{p}
		}(), "outside the 2-level scale"},
		{"tool a role can never hold", func() []*Pack {
			p := base("x")
			p.Tools = Tools{Roles: map[string][]string{"lead": {"kb_open_question"}}}
			return []*Pack{p}
		}(), `not in the catalog`},
		{"duplicate pack id", []*Pack{base("x"), base("x")}, "duplicate id"},
		{"import not registered", func() []*Pack {
			p := base("x")
			p.Imports = []Import{{Pack: base("ghost")}}
			return []*Pack{p}
		}(), "not registered"},
		{"self import", func() []*Pack {
			p := base("x")
			p.Imports = []Import{{Pack: p}}
			return []*Pack{p}
		}(), "imports itself"},
		{"unknown lane", func() []*Pack {
			sub := base("sub")
			p := base("x")
			p.Imports = []Import{{Pack: sub, Lanes: []Lane{"sideways"}}}
			return []*Pack{p, sub}
		}(), "unknown lane"},
		{"server without url", func() []*Pack {
			p := base("x")
			p.Servers = []Server{{Name: "ghidra"}}
			return []*Pack{p}
		}(), "needs a url"},
		{"duplicate server", func() []*Pack {
			p := base("x")
			p.Servers = []Server{{Name: "ghidra", URL: "u"}, {Name: "ghidra", URL: "u"}}
			return []*Pack{p}
		}(), "duplicate server"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := NewRegistry(c.ps...)
			if err == nil {
				t.Fatalf("expected an error mentioning %q", c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not mention %q", err, c.want)
			}
		})
	}
}

// An import cycle is caught at registration, not at run time.
func TestImportCycleIsRefused(t *testing.T) {
	a, b := base("a"), base("b")
	a.Imports = []Import{{Pack: b}}
	b.Imports = []Import{{Pack: a}}
	_, err := NewRegistry(a, b)
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("a two-pack import cycle must be refused at registration, got %v", err)
	}
}

// Capability can grow in the lanes that act on the world while the lane that
// decides what is proven stays untouched. Mutation: make Import.applies ignore
// the lane list and this fails.
func TestImportsApplyPerLane(t *testing.T) {
	sub := base("sub")
	sub.Provenance = append(sub.Provenance, Provenance{ID: "process", ProofCapable: true, DirectAllowed: true})
	owner := base("owner")
	owner.Imports = []Import{{Pack: sub, Lanes: []Lane{LaneDynamic, LaneExecution}}}

	r := MustRegistry(owner, sub)
	static, err := r.Resolve("owner", LaneStatic)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := static.Source("process"); ok {
		t.Fatal("the static lane must not inherit a dynamic-lane import's provenance")
	}
	dynamic, err := r.Resolve("owner", LaneDynamic)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := dynamic.Source("process"); !ok {
		t.Fatal("the dynamic lane must inherit the import's provenance")
	}
	execution, err := r.Resolve("owner", LaneExecution)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := execution.Source("process"); !ok {
		t.Fatal("the execution lane must inherit the import's provenance")
	}
}

// The conflict rule: the same provenance with different flags is an error, never
// last-wins. Silently taking one pack's ProofCapable over another's is the
// quiet divergence the proof rule exists to prevent.
func TestConflictingDefinitionsAreAnError(t *testing.T) {
	sub := base("sub")
	sub.Provenance[0].ProofCapable = false
	owner := base("owner")
	owner.Imports = []Import{{Pack: sub}}

	_, err := NewRegistry(owner, sub)
	if err == nil {
		t.Fatal("conflicting ProofCapable definitions must fail registration")
	}
	for _, want := range []string{"quote", "owner", "sub", "proof_capable"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q must name %q", err, want)
		}
	}
}

// A scale, a voice and a policy have one owner. An import contributes
// vocabulary, never a second frame.
func TestResolveKeepsTheOwnersFrame(t *testing.T) {
	sub := base("sub")
	sub.Assessment = Assessment{Levels: []string{"minor", "major"}, MinimumVerified: 2}
	sub.Prompts = Prompts{Lead: "sub voice", Dynamic: "sub dynamic"}
	sub.Authorization = "sub authorization"
	sub.Methodology = "SUB METHOD"
	sub.Outcomes = append(sub.Outcomes, Outcome{ID: "absent", NoteRequired: true})

	owner := base("owner")
	owner.Assessment = Assessment{Levels: []string{"low", "high", "critical"}, MinimumVerified: 3}
	owner.Prompts = Prompts{Lead: "owner voice"}
	owner.Authorization = "owner authorization"
	owner.Methodology = "OWNER METHOD"
	owner.Imports = []Import{{Pack: sub}}

	r := MustRegistry(owner, sub)
	got, err := r.Resolve("owner", LaneStatic)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.Assessment.Levels, ",") != "low,high,critical" || got.Assessment.MinimumVerified != 3 {
		t.Fatalf("assessment merged: %+v", got.Assessment)
	}
	if got.Prompts.Lead != "owner voice" || got.Prompts.Dynamic != "" {
		t.Fatalf("prompts merged: %+v", got.Prompts)
	}
	if got.Authorization != "owner authorization" {
		t.Fatalf("authorization merged: %q", got.Authorization)
	}
	// Vocabulary does merge, in declaration order.
	if _, ok := got.Outcome("absent"); !ok {
		t.Fatal("outcomes must merge")
	}
	if got.Methodology != "OWNER METHOD\n\nSUB METHOD" {
		t.Fatalf("methodology order: %q", got.Methodology)
	}
}

// A pack imported by two others contributes its text once.
func TestDiamondImportContributesOnce(t *testing.T) {
	shared := base("shared")
	shared.Methodology = "SHARED"
	left, right := base("left"), base("right")
	left.Imports = []Import{{Pack: shared}}
	right.Imports = []Import{{Pack: shared}}
	top := base("top")
	top.Methodology = "TOP"
	top.Imports = []Import{{Pack: left}, {Pack: right}}

	r := MustRegistry(top, left, right, shared)
	got, err := r.Resolve("top", LaneStatic)
	if err != nil {
		t.Fatal(err)
	}
	if got.Methodology != "TOP\n\nSHARED" {
		t.Fatalf("a shared import must appear once: %q", got.Methodology)
	}
}

// A conflict is resolvable, explicitly, in the pack definition: skip the
// import's copy, or rename it so both coexist.
func TestImportCanSkipAConflictingDefinition(t *testing.T) {
	sub := base("sub")
	sub.Provenance[0].ProofCapable = false
	owner := base("owner") // defines quote as proof-capable
	owner.Imports = []Import{{Pack: sub, Skip: []string{"quote"}}}

	r := MustRegistry(owner, sub)
	got, err := r.Resolve("owner", LaneStatic)
	if err != nil {
		t.Fatalf("a skip must resolve the conflict, not fail: %v", err)
	}
	s, ok := got.Source("quote")
	if !ok || !s.ProofCapable {
		t.Fatalf("the owner's definition must survive the skip: %+v", s)
	}
}

func TestImportCanRenameAConflictingDefinition(t *testing.T) {
	sub := base("sub")
	sub.Provenance[0].ProofCapable = false
	owner := base("owner")
	owner.Imports = []Import{{Pack: sub, Remap: map[string]string{"quote": "sub_quote"}}}

	r := MustRegistry(owner, sub)
	got, err := r.Resolve("owner", LaneStatic)
	if err != nil {
		t.Fatalf("a remap must resolve the conflict, not fail: %v", err)
	}
	s, ok := got.Source("quote")
	if !ok || !s.ProofCapable {
		t.Fatalf("the owner's definition must be untouched: %+v", s)
	}
	s, ok = got.Source("sub_quote")
	if !ok || s.ProofCapable {
		t.Fatalf("the renamed definition must keep its own flags: %+v", s)
	}
}

// An outer statement reaches the whole subtree it imports.
func TestSkipAppliesToTheImportedSubtree(t *testing.T) {
	deep := base("deep")
	deep.Provenance = append(deep.Provenance, Provenance{ID: "process", ProofCapable: true, DirectAllowed: true})
	mid := base("mid")
	mid.Imports = []Import{{Pack: deep}}
	top := base("top")
	top.Imports = []Import{{Pack: mid, Skip: []string{"process"}}}

	r := MustRegistry(top, mid, deep)
	got, err := r.Resolve("top", LaneStatic)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Source("process"); ok {
		t.Fatal("a skip on the import must cover what that import brings in")
	}
}

func TestGetFallsBackToTheDefaultPack(t *testing.T) {
	r := MustRegistry(base("first"), base("second"))
	p, err := r.Get("")
	if err != nil || p.ID != "first" {
		t.Fatalf("empty id must mean the default pack, got %v %v", p, err)
	}
	if _, err := r.Get("ghost"); err == nil || !strings.Contains(err.Error(), "first, second") {
		t.Fatalf("an unknown pack must name the registered ones, got %v", err)
	}
}

// Tool names follow the convention unless the pack says otherwise.
func TestToolNameResolution(t *testing.T) {
	p := base("x")
	if got := p.ToolName("ghidra", "get_disassembly"); got != "mcp__ghidra__get_disassembly" {
		t.Fatalf("default convention: %q", got)
	}
	p.Resolve = func(server, tool string) (string, bool) {
		if server == "ida" {
			return "ida_" + tool, true
		}
		return "", false
	}
	if got := p.ToolName("ida", "get_disassembly"); got != "ida_get_disassembly" {
		t.Fatalf("custom resolver: %q", got)
	}
	if got := p.ToolName("ghidra", "get_disassembly"); got != "mcp__ghidra__get_disassembly" {
		t.Fatalf("resolver miss must fall back to the convention: %q", got)
	}
}

// Lanes, data policy and the reviewer contract are checked at registration:
// a typo in any of them would otherwise be a silent permission change.
func TestBoundaryFieldsAreValidated(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Pack)
		want string
	}{
		{"unknown lane", func(p *Pack) { p.Lanes = []Lane{LaneStatic, "shell"} }, `unknown lane "shell"`},
		{"lanes without static", func(p *Pack) { p.Lanes = []Lane{LaneDynamic} }, "lanes must include static"},
		{"unknown data policy", func(p *Pack) { p.DataPolicy = "mostly_local" }, "data_policy"},
		{"reviewer without the reply contract", func(p *Pack) { p.Prompts.Reviewer = `Reply {"parts": [...]}` }, `missing "unsupported"`},
	}
	for _, c := range cases {
		p := base("x")
		c.mut(p)
		if _, err := NewRegistry(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	p := base("x")
	p.Lanes = []Lane{LaneStatic}
	r, err := NewRegistry(p)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := r.Get("x")
	if got.LaneError(LaneStatic) != nil || got.LaneError(LaneExecution) == nil || got.LaneError(LaneDynamic) == nil {
		t.Fatal("a static-only pack must refuse the dynamic and execution lanes")
	}
	// No Lanes means every lane: existing packs are unchanged.
	if base("y").LaneError(LaneExecution) != nil {
		t.Fatal("a pack without Lanes refused a lane")
	}
}

// RequiresRecord is a proof-relevant flag: two packs disagreeing on it is a
// conflict like ProofCapable.
func TestRequiresRecordConflictIsAnError(t *testing.T) {
	sub := base("sub")
	sub.Provenance[0].RequiresRecord = true
	owner := base("owner")
	owner.Imports = []Import{{Pack: sub}}
	if _, err := NewRegistry(owner, sub); err == nil || !strings.Contains(err.Error(), "requires_record") {
		t.Fatalf("RequiresRecord disagreement: %v", err)
	}
}
