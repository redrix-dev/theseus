package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/permission"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/mcpclient"
	"github.com/redrix-dev/theseus/internal/store"
)

func TestEmptyAllowlistMeansNoTools(t *testing.T) {
	e := &Engine{clients: map[string]*mcpclient.Client{}, toolList: map[string][]mcpclient.RemoteTool{}}
	rc := runCtx{pack: testPack, ws: config.Project{ID: "ws", ProjectDir: t.TempDir()}, thread: store.Thread{ID: "t"}}
	tools, _ := e.toolsFor(context.Background(), rc, config.App{}, config.Role{}, "lead", true)
	if tools == nil || len(tools) != 0 {
		t.Fatalf("empty allowlist must give a non-nil empty list (nil makes agentcore add Bash/Write), got %v", tools)
	}
}

func TestFolderToolsStayInside(t *testing.T) {
	root := t.TempDir()
	tools := folderTools(root, false)
	var read confined
	for _, tl := range tools {
		if tl.Name() == "Read" {
			read = tl.(confined)
		}
	}
	ctx := context.Background()
	for path, want := range map[string]permission.Behavior{
		filepath.Join(root, "notes.md"):                permission.Allow,
		"sub/file.txt":                                 permission.Allow,
		filepath.Join(root, "..", "secret"):            permission.Deny,
		"../../etc/passwd":                             permission.Deny,
		filepath.Join(filepath.Dir(root), "elsewhere"): permission.Deny,
	} {
		in, _ := json.Marshal(map[string]string{"file_path": path})
		if got := read.CheckPermissions(ctx, in, permission.Context{}).Behavior; got != want {
			t.Errorf("%s: got %s want %s", path, got, want)
		}
	}
	for _, tl := range tools {
		if tl.Name() == "Write" || tl.Name() == "Edit" {
			t.Fatal("write tools offered on a read-only folder")
		}
	}
}

func TestProbeVerdicts(t *testing.T) {
	think := func(s string) llm.ContentBlock { return llm.ContentBlock{Type: llm.BlockThinking, Thinking: s} }
	call := `<tool_call>{"name":"lookup_function","arguments":{"address":"0x140012a40"}}</tool_call>`
	cases := []struct {
		name    string
		msg     llm.Message
		stop    string
		err     error
		verdict string
		ok      bool
	}{
		{"native", llm.Message{Content: []llm.ContentBlock{{Type: llm.BlockToolUse, Name: "lookup_function", Input: []byte(`{"address":"0x140012a40"}`)}}}, "tool_use", nil, "native", true},
		{"text", llm.Message{Content: []llm.ContentBlock{llm.TextBlock(call)}}, "end_turn", nil, "recovered", true},
		{"reasoning only", llm.Message{Content: []llm.ContentBlock{think("plan: " + call)}}, "end_turn", nil, "in_reasoning", true},
		{"ran out while thinking", llm.Message{Content: []llm.ContentBlock{think("long chain of thought")}}, "max_tokens", nil, "truncated", false},
		{"reasoned, no call", llm.Message{Content: []llm.ContentBlock{think("hmm"), llm.TextBlock("It is at 0x140012a40.")}}, "end_turn", nil, "no_call", false},
		{"endpoint refuses tools", llm.Message{}, "", errors.New("400: deepseek-reasoner does not support Function Calling"), "error", false},
	}
	for _, c := range cases {
		r := classifyProbe(c.msg, c.stop, llm.Usage{}, c.err, time.Second, 8192)
		if r.Verdict != c.verdict || r.OK != c.ok {
			t.Errorf("%s: got %s ok=%v (%s), want %s ok=%v", c.name, r.Verdict, r.OK, r.Detail, c.verdict, c.ok)
		}
	}
	// The reply a DeepSeek R1 endpoint gave on 2026-11-21: prose, tool never named.
	r1 := llm.Message{Content: []llm.ContentBlock{llm.TextBlock("I cannot directly execute code or access memory addresses to perform a lookup. If you have the necessary tools (like debuggers, disassemblers) you can set a breakpoint at address `0x140012a40`.")}}
	if r := classifyProbe(r1, "end_turn", llm.Usage{}, nil, 0, 8192); r.Verdict != "no_call" || !strings.Contains(r.Detail, "never saw it") {
		t.Errorf("R1-style reply not diagnosed: %s %s", r.Verdict, r.Detail)
	}
	declined := llm.Message{Content: []llm.ContentBlock{llm.TextBlock("I won't call lookup_function for that address.")}}
	if r := classifyProbe(declined, "end_turn", llm.Usage{}, nil, 0, 8192); strings.Contains(r.Detail, "never saw it") {
		t.Errorf("a model that named the tool was told it never saw it: %s", r.Detail)
	}
	if r := classifyProbe(llm.Message{}, "", llm.Usage{}, errors.New("does not support Function Calling"), 0, 1); !strings.Contains(r.Detail, "not to accept tools") {
		t.Errorf("tool refusal not explained: %s", r.Detail)
	}
}

func TestReviewVerdicts(t *testing.T) {
	offered := []store.Claim{{ID: 5}, {ID: 8}}
	cases := []struct {
		name, reply string
		ok          bool
		err         bool
	}{
		{"all parts covered", "```json\n{\"parts\":[{\"part\":\"which functions\",\"claims\":[5]},{\"part\":\"what each does\",\"claims\":[8]}],\"unsupported\":\"\"}\n```", true, false},
		{"a part with no claim", `{"parts":[{"part":"which functions","claims":[5]},{"part":"named","claims":[]}],"unsupported":""}`, false, false},
		{"cites a claim that was not offered", `{"parts":[{"part":"which functions","claims":[99]}],"unsupported":""}`, false, false},
		{"unsupported claim", `{"parts":[{"part":"which functions","claims":[5]}],"unsupported":"0xfed80300 is PCI config space"}`, false, false},
		{"\"none\" is not a claim", `prose {x} then {"parts":[{"part":"p","claims":[8]}],"unsupported":"none"}`, true, false},
		{"no parts", `{"parts":[],"unsupported":""}`, false, false},
		{"ids as strings (seen from Qwen3.5-9B)", `{"parts":[{"part":"calls","claims":["5","claim 8"]}],"unsupported":""}`, true, false},
		{"after a long thinking preamble", "Thinking Process:\n1. **Analyze** {the question}\n\n" + `{"parts":[{"part":"calls","claims":[5]}],"unsupported":""}`, true, false},
		{"plain yes", `{"answers": true}`, false, true},
		{"prose", `The claims answer it.`, false, true},
	}
	for _, c := range cases {
		v, err := parseVerdict(c.reply)
		if (err != nil) != c.err {
			t.Errorf("%s: parse err %v", c.name, err)
			continue
		}
		if err != nil {
			continue
		}
		if ok, why := judge(v, offered); ok != c.ok {
			t.Errorf("%s: judge = %v (%s), want %v", c.name, ok, why, c.ok)
		}
	}
}
