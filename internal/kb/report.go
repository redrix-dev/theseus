package kb

import (
	"fmt"
	"strings"

	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/store"
)

// Report assembles a disclosure document from a finding and its receipts:
// every cited claim with its verbatim evidence quote and machine-verified
// state, the reproduction steps with their verified observed outputs. This
// is the artifact a submission is written from — every claim in it traces
// to a recorded tool output.
func Report(p *pack.Pack, db *store.DB, wsID string, f store.Assertion) (string, error) {
	var b strings.Builder
	sev := f.Assessment
	if sev == "" {
		sev = "informational"
	}
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(sev), f.Title)
	fmt.Fprintf(&b, "**Status:** %s\n\n", f.Status)
	if f.Summary != "" {
		fmt.Fprintf(&b, "## Summary\n\n%s\n\n", f.Summary)
	}
	if len(f.ClaimIDs) > 0 {
		b.WriteString("## Evidence (machine-verified quotes from recorded tool output)\n\n")
		var dynamic []store.Claim
		var cited []store.Claim
		for _, id := range f.ClaimIDs {
			claim, err := db.Claim(wsID, id)
			if err != nil {
				fmt.Fprintf(&b, "- claim %d: %s\n\n", id, err)
				continue
			}
			arts, _ := db.ClaimArtifacts(wsID, claim.ID)
			ev := checkEvidence(p, db, claim, arts)
			cited = append(cited, claim)
			verified := "quote verified against recorded tool output"
			if ev.FromArtifact && !ev.FromRecorded {
				verified = "selection verified against the attached artifact"
			}
			if ev.FromRecord {
				verified = "selection verified against evidence record " + claim.Address + " (digest re-checked)"
			}
			if !ev.Verified {
				verified = "TESTIMONY: no verified evidence selection"
			}
			fmt.Fprintf(&b, "- **%s** (@%s, %s/%s, %s)\n\n", claim.Claim, claim.Address, claim.Confidence, claim.Source, verified)
			if claim.Evidence != "" {
				fmt.Fprintf(&b, "  > %s\n\n", strings.ReplaceAll(claim.Evidence, "\n", "\n  > "))
			}
			if claim.Source == "dynamic" {
				dynamic = append(dynamic, claim)
			}
		}
		if len(dynamic) > 0 {
			b.WriteString("### Runtime validation\n\n")
			b.WriteString("The following claims were validated against the **live running system**, not the static binary:\n\n")
			for _, claim := range dynamic {
				fmt.Fprintf(&b, "- **%s** — probe output quoted above\n", claim.Claim)
			}
			b.WriteString("\n")
		}
		c, cerr := Corroborate(db, wsID, cited)
		if cerr != nil {
			return "", cerr
		}
		fmt.Fprintf(&b, "## Corroboration\n\nIndependent chains among the cited claims, counted per relation as connected components (never summed): **source** %d · **mechanism** %d · **acquisition** %d.\n\n", c.Source, c.Mechanism, c.Acquisition)
		if len(c.Unresolved) > 0 {
			fmt.Fprintf(&b, "Unresolved: %s. A missing identifier or derivation leaves that comparison uncertified; the count is what the record supports.\n\n", strings.Join(c.Unresolved, ", "))
		}
		b.WriteString("A shared value on one relation does not collapse the others: several mechanisms reading one artifact corroborate the mechanism, not the sampling. Counts are what the record supports, not a claim about the world.\n\n")
	}
	if len(f.Repro) > 0 {
		b.WriteString("## Reproduction\n\n")
		for i, s := range f.Repro {
			fmt.Fprintf(&b, "%d. **%s**\n\n", i+1, s.Action)
			if s.Observed != "" {
				mark := "verified"
				if !s.Verified {
					mark = "NOT verified"
				}
				fmt.Fprintf(&b, "   observed (%s):\n\n   > %s\n\n", mark, strings.ReplaceAll(s.Observed, "\n", "\n   > "))
			}
		}
	}
	if len(f.ClaimIDs) == 0 && len(f.Repro) == 0 {
		b.WriteString("_No evidence attached._\n")
	}
	return b.String(), nil
}
