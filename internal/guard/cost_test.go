package guard

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// OpenAI-compatible APIs report input_tokens INCLUDING cached tokens, and
// providers bill cache reads far below fresh input (OpenCode Go's own logs:
// ~$0.26/M cached against $1.40/M fresh, 84% of a run's input cached). The
// recorder must split the two when CacheReadPrice is set, or a cache-heavy
// run overstates cost by 2-3x — measured live: $4.82 recorded vs $2.14
// billed on identical tokens.
func TestCostSplitsCacheReads(t *testing.T) {
	p := RecordProvider{
		InputPrice: 1.40, OutputPrice: 4.40, CacheReadPrice: 0.26,
	}
	u := llm.Usage{InputTokens: 2749141, CacheReadTokens: 2356288, OutputTokens: 147845}
	got := p.cost(u)
	// (fresh 392,853 * $1.40 + cached 2,356,288 * $0.26 + out 147,845 * $4.40) / 1e6
	want := (392853*1.40 + 2356288*0.26 + 147845*4.40) / 1e6
	if got != want {
		t.Fatalf("cost = $%.4f, want $%.4f", got, want)
	}
	// The overcharge it prevents: charging everything at input price.
	naive := (2749141*1.40 + 147845*4.40) / 1e6
	if got >= naive {
		t.Fatalf("the split should be cheaper than naive: $%.4f vs $%.4f", got, naive)
	}
	// CacheReadPrice unset keeps the old behavior: cache billed as input.
	// Epsilon: the two sides sum the same terms in a different order, and
	// last-bit float differences are not a pricing change.
	p.CacheReadPrice = 0
	const eps = 1e-9
	got2 := p.cost(u)
	if got2 < naive-eps || got2 > naive+eps {
		t.Fatalf("unset cache price should fall back to input pricing: $%.9f vs $%.9f", got2, naive)
	}
	// A provider that over-reports cache reads never yields a negative cost.
	p.CacheReadPrice = 0.26
	u.CacheReadTokens = u.InputTokens + 999
	if p.cost(u) < 0 {
		t.Fatalf("negative cost from oversized cache reporting: %.4f", p.cost(u))
	}
}
