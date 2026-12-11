package engine

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/store"
)

// The micro toggle adapts workers for small-context models (measured
// 2026-11-22: a worker's birth prompt is ~4.6k tokens of an 8,192 window;
// multi-read turns overflow before compaction can act, because AutoCompact
// preserves the recent tail and a young conversation is all tail). Its three
// effects each get a guard here.

func TestMicroToolSetIntersectsAndKeepsKB(t *testing.T) {
	allow := []string{
		"mcp__ghidra__get_disassembly", "mcp__ghidra__list_functions", "mcp__ghidra__get_xrefs_to",
		"mcp__ghidra__rename_symbols_batch", "LS", "Read", "kb_record_claim", "kb_list",
	}
	micro := pack.Expand(reveng.Pack.Tools.Micro, []string{"ghidra"})
	got := microToolList(allow, micro)
	want := []string{
		"mcp__ghidra__get_disassembly", "kb_record_claim", "kb_record_coverage", "kb_list",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("micro tools = %v, want %v", got, want)
	}
	// An allowlist with none of the surgical reads still keeps the KB trio:
	// a worker that cannot record is a bug, not a configuration.
	got = microToolList([]string{"LS", "Read", "mcp__ghidra__list_strings"}, micro)
	if strings.Join(got, ",") != "kb_record_claim,kb_record_coverage,kb_list" {
		t.Fatalf("KB trio must survive any allowlist: %v", got)
	}
}

// U11: the surgical set used to name mcp__ghidra__* outright, so a project
// whose server is called something else got a micro worker that could not read.
// The pack declares the server as "*" and the workspace resolves it.
// Mutation: declare Micro with mcp__ghidra__ and this fails.
func TestMicroToolsResolveAgainstTheConfiguredServer(t *testing.T) {
	ws := config.DefaultProject(reveng.Pack, "t", t.TempDir())
	ws.MCP = []config.MCPServer{{Name: "ida", URL: "http://127.0.0.1:8081/mcp", Enabled: true}}
	ws.Worker.Tools = ws.ToolNames(reveng.Pack.Tools.Roles["worker"])

	got := strings.Join(microToolList(ws.Worker.Tools, ws.ToolNames(reveng.Pack.Tools.Micro)), ",")
	for _, want := range []string{"mcp__ida__get_disassembly", "mcp__ida__get_pseudocode"} {
		if !strings.Contains(got, want) {
			t.Fatalf("micro must resolve against the ida server, got %v", got)
		}
	}
	if strings.Contains(got, "mcp__ghidra__") {
		t.Fatalf("ghidra is not configured for this project, got %v", got)
	}
}

func TestMicroRoleCapsTurns(t *testing.T) {
	yes := true
	ws := config.Project{MicroWorkers: &yes}
	on := microRole(ws, config.Role{MaxTurns: 25})
	if on.MaxTurns != microWorkerMaxTurns {
		t.Fatalf("micro caps 25 turns to %d, got %d", microWorkerMaxTurns, on.MaxTurns)
	}
	if r := microRole(ws, config.Role{MaxTurns: 2}); r.MaxTurns != 2 {
		t.Fatalf("a tighter manual cap must win: %d", r.MaxTurns)
	}
	no := config.Project{} // MicroWorkers nil = off
	if r := microRole(no, config.Role{MaxTurns: 25}); r.MaxTurns != 25 {
		t.Fatalf("micro off must not touch turns: %d", r.MaxTurns)
	}
}

func TestMicroDisciplineInWorkerPromptOnly(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Open(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dir, "deck.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	yes := true
	ws := config.DefaultProject(reveng.Pack, "micro", dir)
	ws.MicroWorkers = &yes
	if err := cfg.Update(func(a *config.App) error { a.Projects = []config.Project{ws}; return nil }); err != nil {
		t.Fatal(err)
	}
	e := New(cfg, db, dir, testPacks)
	rc := runCtx{pack: testPack, ws: ws, thread: store.Thread{ID: "t1", ProjectID: ws.ID}}

	workerParts := strings.Join(e.systemPrompt(rc, ws.Worker, false, nil), "\n")
	if !strings.Contains(workerParts, "Small-context discipline") {
		t.Fatal("micro workers must carry the one-read discipline block")
	}
	leadParts := strings.Join(e.systemPrompt(rc, ws.Lead, true, nil), "\n")
	if strings.Contains(leadParts, "Small-context discipline") {
		t.Fatal("the lead must not carry worker discipline")
	}
	rc.ws.MicroWorkers = nil
	offParts := strings.Join(e.systemPrompt(rc, ws.Worker, false, nil), "\n")
	if strings.Contains(offParts, "Small-context discipline") {
		t.Fatal("micro off must not add the discipline block")
	}
}
