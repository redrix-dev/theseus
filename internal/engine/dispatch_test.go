package engine

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/store"
)

// Run 5: the "already known" block inlined every claim ever recorded at the
// dispatched addresses into the worker's birth prompt — 7,505 tokens at
// birth against a 7,000-token window, and both workers died on turn 2.
// The block must stay bounded no matter how fat the KB gets, and it must
// say how many claims it dropped so the worker knows to read kb_list.
func TestKnownClaimsBlockIsBounded(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	// Fifty claims on one address, one more than the cap.
	for i := 0; i < knownClaimsCap+38; i++ {
		f := store.Claim{
			ProjectID: "ws", ThreadID: "th", Claim: strings.Repeat("x", 500), // long claims
			Confidence: "observed", Source: "decompiler", Address: "0x14000231c",
		}
		if err := db.AddClaim(&f); err != nil {
			t.Fatal(err)
		}
	}
	block, err := knownClaimsBlock(db, "ws", []string{"0x14000231c"})
	if err != nil {
		t.Fatal(err)
	}
	if block == "" {
		t.Fatal("block should not be empty")
	}
	if got := strings.Count(block, "\n"); got > knownClaimsCap+4 {
		t.Fatalf("block has %d lines, cap is %d:\n%s", got, knownClaimsCap, block)
	}
	if len(block) > knownClaimsCap*(160+30)+200 {
		t.Fatalf("block is %d bytes; each line is capped at 160 runes plus the pointer", len(block))
	}
	if !strings.Contains(block, "+38 more recorded claims") {
		t.Fatalf("the block must count what it dropped:\n%.200s", block)
	}
	// Lines are truncated, not dropped mid-flight: 500-char claims come
	// through at ~160 runes with an ellipsis.
	if !strings.Contains(block, "…") {
		t.Fatalf("long claims should be truncated with an ellipsis:\n%.200s", block)
	}
}
