package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/pack/packtest"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
)

// "workspaces" was the config key before the rename. A file from an earlier
// build must open with its projects intact, and the next write drops the old
// key instead of keeping two spellings forever.
func TestOldConfigKeyIsReadOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	old := `{"profiles":[],"workspaces":[{"id":"w1","name":"old","project_dir":"/tmp","pack":"reveng","lead":{"prompt":"p","tools":["kb_list"],"max_turns":1}}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	app := s.Get()
	if len(app.Projects) != 1 || app.Projects[0].Name != "old" || app.Projects[0].Lead.Prompt != "p" {
		t.Fatalf("the old key did not load: %+v", app.Projects)
	}
	if err := s.Update(func(*App) error { return nil }); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"workspaces"`) {
		t.Fatalf("the old key survived a write:\n%s", b)
	}
	if !strings.Contains(string(b), `"projects"`) {
		t.Fatalf("the new key is missing:\n%s", b)
	}
}

// A pack does not know what a project calls its servers. The workspace
// resolves the wildcard against the servers it has.
func TestToolNamesExpandPerEnabledServer(t *testing.T) {
	ws := Project{MCP: []MCPServer{
		{Name: "ida", URL: "http://example/mcp", Enabled: true},
		{Name: "ghidra", URL: "http://example/mcp", Enabled: true},
		{Name: "off", URL: "http://example/mcp", Enabled: false},
	}}
	got := strings.Join(ws.ToolNames([]string{"mcp__*__get_disassembly", "kb_record_claim"}), ",")
	want := "mcp__ida__get_disassembly,mcp__ghidra__get_disassembly,kb_record_claim"
	if got != want {
		t.Fatalf("expansion:\n got %s\nwant %s", got, want)
	}

	// A concrete name is already a tool, not a declaration.
	got = strings.Join(ws.ToolNames([]string{"mcp__ghidra__list_functions"}), ",")
	if got != "mcp__ghidra__list_functions" {
		t.Fatalf("a stored allowlist entry must pass through: %s", got)
	}

	// No servers means no such tool exists; the name must not survive as a
	// phantom allowlist entry that only produces warnings.
	if got := (Project{}).ToolNames([]string{"mcp__*__get_disassembly"}); len(got) != 0 {
		t.Fatalf("a wildcard with no servers resolves to nothing, got %v", got)
	}
}

func TestDefaultProjectComesFromThePack(t *testing.T) {
	dir := t.TempDir()
	ws := DefaultProject(reveng.Pack, "p", dir)
	if ws.Pack != "reveng" || ws.Name != "p" || ws.ProjectDir != dir {
		t.Fatalf("identity: %+v", ws)
	}
	if len(ws.MCP) != 1 || ws.MCP[0].Name != "ghidra" || !ws.MCP[0].Enabled {
		t.Fatalf("the pack's server was not configured: %+v", ws.MCP)
	}
	lead := strings.Join(ws.Lead.Tools, ",")
	if !strings.Contains(lead, "mcp__ghidra__get_pseudocode") {
		t.Fatalf("a new workspace must carry concrete tool names: %s", lead)
	}
	if strings.Contains(lead, "mcp__*__") {
		t.Fatalf("a declaration leaked into the stored allowlist: %s", lead)
	}
	if ws.Lead.Prompt != reveng.Pack.Prompts.Lead {
		t.Fatal("lead prompt is not the pack's")
	}

	// A pack with no MCP tools gets no server.
	docs := DefaultProject(packtest.Pack, "d", dir)
	if len(docs.MCP) != 0 {
		t.Fatalf("a pack that declares no server must configure none: %+v", docs.MCP)
	}
	if strings.Contains(strings.Join(docs.Lead.Tools, ","), "mcp__") {
		t.Fatalf("documents tools: %v", docs.Lead.Tools)
	}
}
