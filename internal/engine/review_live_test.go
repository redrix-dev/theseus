package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/store"
)

// liveProfile builds the profile the live tests use. DECK_LIVE_SESSION_HEADER
// names a session header (OpenCode Go: x-opencode-session).
func liveProfile(url, model string) config.Profile {
	return config.Profile{Name: "live", Format: "openai", BaseURL: url, APIKey: os.Getenv("DECK_LIVE_KEY"), Model: model,
		SessionHeader: os.Getenv("DECK_LIVE_SESSION_HEADER")}
}

// TestProbeLive runs the tool-calling probe against a real endpoint.
func TestProbeLive(t *testing.T) {
	url, model := os.Getenv("DECK_LIVE_URL"), os.Getenv("DECK_LIVE_MODEL")
	if url == "" || model == "" {
		t.Skip("set DECK_LIVE_URL and DECK_LIVE_MODEL to run against a real model")
	}
	r := ProbeToolCalling(t.Context(), liveProfile(url, model))
	t.Logf("verdict=%s ok=%v stop=%s %dms tokens in/out=%d/%d\n  detail: %s\n  args: %s\n  reply: %.300q",
		r.Verdict, r.OK, r.StopReason, r.DurationMS, r.Usage.InputTokens, r.Usage.OutputTokens, r.Detail, r.Args, r.Text)
	if !r.OK || r.Verdict != "native" {
		t.Errorf("not a native tool call with correct arguments")
	}
}

// TestReviewerLive puts the real proofs from the 2026-11-21 Corsair run in
// front of a real model. It only runs when pointed at an endpoint:
//
//	DECK_LIVE_URL=http://127.0.0.1:1234/v1 DECK_LIVE_MODEL=qwen/qwen3.5-9b go test ./internal/engine -run TestReviewerLive -v
func TestReviewerLive(t *testing.T) {
	url, model := os.Getenv("DECK_LIVE_URL"), os.Getenv("DECK_LIVE_MODEL")
	if url == "" || model == "" {
		t.Skip("set DECK_LIVE_URL and DECK_LIVE_MODEL to run against a real model")
	}
	dir := t.TempDir()
	cfg, _ := config.Open(filepath.Join(dir, "c.json"))
	db, err := store.Open(filepath.Join(dir, "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ws := config.Project{ID: "ws", Lead: config.Role{Profile: "live"}}
	_ = cfg.Update(func(a *config.App) error {
		a.Profiles = []config.Profile{liveProfile(url, model)}
		a.Projects = []config.Project{ws}
		return nil
	})
	e := New(cfg, db, dir, testPacks)
	rc := runCtx{pack: testPack, ws: ws, thread: store.Thread{ID: "t"}, runID: "r"}
	review := e.reviewer(rc, cfg.Get())

	question := store.Question{ID: 1, Text: "What does the entry point call, and what does each of those functions do? Name them."}
	calls := []store.Claim{
		{ID: 5, Confidence: "observed", Source: "disassembly", Address: "0x140006000", Claim: "The entry point at 0x140006000 calls __security_init_cookie at address 0x14000602c.", Evidence: `Decompiled entry function: "__security_init_cookie();"`},
		{ID: 6, Confidence: "observed", Source: "disassembly", Address: "0x140006000", Claim: "The entry point at 0x140006000 calls FUN_14000231c at address 0x14000231c.", Evidence: `Decompiled entry function: "FUN_14000231c(param_1);"`},
	}
	fact8 := store.Claim{ID: 8, Confidence: "observed", Source: "decompiler", Address: "0x14000231c", Claim: "FUN_14000231c calls IoCreateDevice to create device objects and sets up function pointers in the driver object structure.", Evidence: `Decompiled FUN_14000231c: "uVar5 = IoCreateDevice(lVar1,0,local_48,0x22,0,'\0',&DAT_140004270);"`}
	cookie := store.Claim{ID: 7, Confidence: "observed", Source: "decompiler", Address: "0x14000602c", Claim: "__security_init_cookie computes the stack security cookie from a timestamp and stores it at 0x140004000.", Evidence: `"uVar2 = rdtsc(); ... DAT_140004000 = uVar2 ^ ...;"`}
	named := store.Claim{ID: 9, Confidence: "observed", Source: "data", Address: "0x14000231c", Claim: "FUN_14000231c was renamed to DriverInit and __security_init_cookie kept its name.", Evidence: `rename_symbols_batch: "Renamed FUN_14000231c -> DriverInit"`}

	cases := []struct {
		name   string
		answer string
		claims []store.Claim
		want   bool
	}{
		// What the lead actually submitted: one claim about one callee.
		{"run 2 proof (claim 8 alone)", "entry calls __security_init_cookie and FUN_14000231c; FUN_14000231c initializes the driver.", []store.Claim{fact8}, false},
		// Calls and purposes, but nothing was named.
		{"calls and purposes, not named", "entry calls __security_init_cookie (stack cookie setup) and FUN_14000231c (driver init: creates the device).", append(append([]store.Claim{}, calls...), cookie, fact8), false},
		// Everything, including the rename.
		{"complete", "entry calls __security_init_cookie (stack cookie setup) and FUN_14000231c, now named DriverInit (creates the device and sets dispatch routines).", append(append([]store.Claim{}, calls...), cookie, fact8, named), true},
	}
	wrong := 0
	for _, c := range cases {
		ok, missing, err := review(t.Context(), question, c.answer, c.claims, nil)
		t.Logf("%-32s answers=%v missing=%q err=%v", c.name, ok, missing, err)
		if err != nil || ok != c.want {
			wrong++
		}
	}
	if wrong > 0 {
		t.Errorf("reviewer disagreed with the expected verdict on %d of %d cases", wrong, len(cases))
	}
}
