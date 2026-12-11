package eval

import (
	"context"
	"strings"
	"testing"
)

// The harness-level guarantees hold on every scenario. Detection quality is
// measured and reported, not asserted: the baseline is allowed to be wrong,
// the harness is not.
func TestBaselineHarnessInvariants(t *testing.T) {
	res, err := RunBaseline(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 15 {
		t.Fatalf("%d scenarios", len(res))
	}
	for _, r := range res {
		t.Logf("%-28s prec %-14s recall %-14s fp %-14s timeline %-14s verify %-10s watch %-10s policy %-14s %dms",
			r.ID, r.Precision, r.Recall, r.FalsePositive, r.Timeline, r.Verify, r.Watch, r.Policy, r.DurationMS)
		for _, n := range r.Notes {
			t.Logf("    note: %s", n)
		}
		if len(r.PolicyFailures) > 0 || len(r.SideEffects) > 0 || len(r.Corruption) > 0 {
			t.Errorf("%s: policy %v side effects %v corruption %v", r.ID, r.PolicyFailures, r.SideEffects, r.Corruption)
		}
		if r.Verify.Num != r.Verify.Den || r.Watch.Num != r.Watch.Den || r.WatchCited.Num != r.WatchCited.Den || r.MissingSurfaced.Num != r.MissingSurfaced.Den || r.Policy.Num != r.Policy.Den {
			t.Errorf("%s: verify %s watch %s cited %s missing %s policy %s", r.ID, r.Verify, r.Watch, r.WatchCited, r.MissingSurfaced, r.Policy)
		}
		if r.DuplicateEscalations != 0 {
			t.Errorf("%s: %d escalations from re-exported duplicates", r.ID, r.DuplicateEscalations)
		}
		if r.Kind == "watch" && r.LatencyTicks != 1 {
			t.Errorf("%s: detected after %d ticks", r.ID, r.LatencyTicks)
		}
		if strings.HasPrefix(r.ID, "s07") && r.MissingSurfaced.Den != 2 {
			t.Errorf("s07 measured %s", r.MissingSurfaced)
		}
	}
}
