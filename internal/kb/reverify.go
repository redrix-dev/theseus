package kb

import (
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/store"
)

// CheckEvidence evaluates a claim's evidence now, against the acquisitions the
// harness holds, without changing the stored label. Reports use it so an
// exported document states what verifies at export time, not what a row says.
func CheckEvidence(p *pack.Pack, db *store.DB, f store.Claim) EvidenceState {
	arts, _ := db.ClaimArtifacts(f.ProjectID, f.ID)
	return checkEvidence(p, db, f, arts)
}

// Reverify re-checks every unverified observed claim's evidence quote against
// its thread's recorded tool output and sets evidence_verified where the
// quote matches, along with the id of the event that carried it. Claims that
// verify but carry no receipt id (recorded before receipt identity shipped)
// are backfilled in place. It exists for claims recorded before verification
// shipped (runs 1–3): the run-4 reviewer refused a proof because its
// load-bearing claims carried paraphrased, never-machine-checked evidence.
//
// A claim whose provenance the pack marks RequiresRecord is checked against
// the evidence record it names, never against tool output.
//
// It is operator-triggered (a button on the Knowledge tab), not a model
// tool: the receipts are already recorded; this pass just stamps them.
func Reverify(p *pack.Pack, db *store.DB, workspaceID string) (checked, fixed int, err error) {
	claims, err := db.Claims(workspaceID, "")
	if err != nil {
		return 0, 0, err
	}
	corpora := map[string][]store.ToolResult{}
	for _, f := range claims {
		if f.Confidence != "observed" || f.Evidence == "" || f.ThreadID == "" {
			continue
		}
		if prov, ok := p.Source(f.Source); ok && prov.RequiresRecord {
			if f.EvidenceVerified && f.EvidenceKind == "record" {
				continue
			}
			checked++
			if ok, _ := RecordSelection(db, f); ok {
				if err := db.SetClaimVerified(workspaceID, f.ID, true, 0, "record"); err != nil {
					return checked, fixed, err
				}
				fixed++
			}
			continue
		}
		if f.EvidenceVerified && (f.ReceiptID != 0 || f.EvidenceKind == "artifact") {
			continue // fully stamped, nothing to learn
		}
		corpus, ok := corpora[f.ThreadID]
		if !ok {
			corpus, err = db.ToolResultTexts(f.ThreadID)
			if err != nil {
				return checked, fixed, err
			}
			corpora[f.ThreadID] = corpus
		}
		checked++
		if verified, receiptID := VerifyQuote(corpus, f.Evidence); verified && !(f.EvidenceVerified && f.ReceiptID == receiptID) {
			if err := db.SetClaimVerified(workspaceID, f.ID, true, receiptID, "recorded"); err != nil {
				return checked, fixed, err
			}
			fixed++
		}
	}
	return checked, fixed, nil
}
