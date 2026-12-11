package reveng

import (
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/pack"
)

// The pack is the old constants, moved. Every expected value here is written
// out literally rather than derived from the pack, so a drift in either
// direction fails: the pack must keep supplying exactly what the core used to
// hardcode, and this test must notice when it stops.
func TestPackIsTodaysVocabulary(t *testing.T) {
	if Pack.ID != "reveng" {
		t.Fatalf("id: %q", Pack.ID)
	}
	wantSources := []string{"decompiler", "disassembly", "xrefs", "data", "binary_text", "dynamic", "ghidra_edit", "operator", "reasoning"}
	if got := strings.Join(Pack.SourceIDs(), ","); got != strings.Join(wantSources, ",") {
		t.Fatalf("provenance drifted:\n got %s\nwant %s", got, strings.Join(wantSources, ","))
	}
	wantOutcomes := []string{"examined", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"}
	if got := strings.Join(Pack.OutcomeIDs(), ","); got != strings.Join(wantOutcomes, ",") {
		t.Fatalf("outcomes drifted:\n got %s\nwant %s", got, strings.Join(wantOutcomes, ","))
	}
	wantLevels := "informational,low,medium,high,critical"
	if got := strings.Join(Pack.Assessment.Levels, ","); got != wantLevels {
		t.Fatalf("assessment drifted: %q", got)
	}

	// The proof rule's own inputs, as the core tested them.
	if s, _ := Pack.Source("binary_text"); s.ProofCapable {
		t.Fatal("binary_text must never prove a question")
	}
	if s, _ := Pack.Source("reasoning"); s.DirectAllowed {
		t.Fatal("a claim reached by reasoning is inferred, not observed")
	}
	for _, id := range []string{"decompiler", "disassembly", "xrefs", "data", "ghidra_edit"} {
		s, ok := Pack.Source(id)
		if !ok || !s.RequiresAddress {
			t.Fatalf("%s claims must carry an address", id)
		}
	}
	for _, id := range []string{"no_issue_found", "ruled_out", "not_applicable"} {
		o, ok := Pack.Outcome(id)
		if !ok || !o.NoteRequired {
			t.Fatalf("%s must require a note", id)
		}
	}
	if o, _ := Pack.Outcome("examined"); o.NoteRequired {
		t.Fatal("examined must not require a note")
	}

	if !strings.HasPrefix(Pack.Prompts.Lead, "You are the lead reverse engineer") {
		t.Fatalf("lead prompt drifted: %q", Pack.Prompts.Lead)
	}
	if !strings.HasPrefix(Pack.Prompts.Worker, "You are a reverse-engineering worker") {
		t.Fatalf("worker prompt drifted: %q", Pack.Prompts.Worker)
	}
	if !strings.HasPrefix(Pack.Prompts.Dynamic, "You are the operator's working partner") {
		t.Fatalf("dynamic prompt drifted: %q", Pack.Prompts.Dynamic)
	}
	if !strings.HasPrefix(Pack.Prompts.Planner, "You are the planner for a reverse-engineering objective") {
		t.Fatalf("planner prompt drifted: %q", Pack.Prompts.Planner)
	}
	if !strings.HasPrefix(Pack.Prompts.Vector, "You are the attack-vector planner") {
		t.Fatalf("vector prompt drifted: %q", Pack.Prompts.Vector)
	}
	if !strings.HasPrefix(Pack.Methodology, "## Knowledge rules (enforced by the tools)") {
		t.Fatalf("methodology drifted: %q", Pack.Methodology)
	}
	if !strings.HasPrefix(Pack.Authorization, "All testing is local to machines I own and control") {
		t.Fatalf("authorization drifted: %q", Pack.Authorization)
	}

	// The role allowlists are the old default tool sets, with the server
	// written as "*" so any configured server can supply them.
	lead := strings.Join(Pack.Tools.Roles["lead"], ",")
	for _, want := range []string{"kb_open_question", "kb_prove_question", "dispatch_worker", "mcp__*__get_pseudocode", "mcp__*__rename_symbols_batch"} {
		if !strings.Contains(lead, want) {
			t.Fatalf("lead allowlist lost %q: %s", want, lead)
		}
	}
	if strings.Contains(lead, "mcp__ghidra__") {
		t.Fatalf("the pack must not name a server outright: %s", lead)
	}
	if len(Pack.Servers) != 1 || Pack.Servers[0].Name != "ghidra" || Pack.Servers[0].URL != "http://127.0.0.1:8080/mcp" {
		t.Fatalf("default server drifted: %+v", Pack.Servers)
	}
	if got := strings.Join(pack.Expand(Pack.Tools.Micro, []string{"ida"}), ","); !strings.Contains(got, "mcp__ida__get_disassembly") {
		t.Fatalf("micro declarations must resolve against any server: %s", got)
	}
	if worker := strings.Join(Pack.Tools.Roles["worker"], ","); strings.Contains(worker, "kb_prove_question") || strings.Contains(worker, "dispatch_worker") {
		t.Fatalf("a worker must not hold lead tools: %s", worker)
	}
	if len(Pack.Tools.Micro) == 0 {
		t.Fatal("the micro tool set is empty")
	}
	if strings.Join(Pack.Tools.Read, ",") == "" || strings.Join(Pack.Tools.Write, ",") == "" {
		t.Fatal("read/write tool sets are empty")
	}
}
