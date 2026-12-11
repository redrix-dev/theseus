// Package packtest is a pack used only by tests.
//
// It is deliberately not reverse engineering: no Ghidra, no addresses, no
// severity scale. If the core still depends on THESEUS's vocabulary while this
// pack is in use, the boundary is not doing its job.
package packtest

import "github.com/redrix-dev/theseus/internal/pack"

// Pack is a two-provenance pack over documents.
var Pack = &pack.Pack{
	ID:          "documents",
	Name:        "Documents",
	Description: "Claims taken from supplied documents, with quoted text as the only receipt.",
	Artifacts: []pack.ArtifactKind{
		{ID: "document", Label: "Document"},
	},
	Provenance: []pack.Provenance{
		{ID: "quote", Label: "Quoted text", Description: "quoted text", ProofCapable: true, RequiresAddress: true, DirectAllowed: true},
		{
			ID: "document_text", Label: "Document text",
			Description:  "text the document's author wrote; never proof",
			ProofCapable: false, DirectAllowed: true,
			ProofRefusal: "rests on document_text; the document's author wrote that text, so it cannot prove a claim",
		},
		{ID: "inference", Label: "Inference", Description: "always inferred", ProofCapable: false, DirectAllowed: false},
	},
	Outcomes: []pack.Outcome{
		{ID: "read", Label: "Read", Description: "read in full"},
		{ID: "absent", Label: "Absent", Description: "not present", NoteRequired: true},
	},
	Assessment: pack.Assessment{
		Levels: []string{"minor", "major"},
	},
	Prompts: pack.Prompts{
		Lead:    "You are a documents analyst. Answer from quoted text only.",
		Worker:  "You are a documents worker. Read one passage and record what it says.",
		Dynamic: "You are the operator's documents partner.",
	},
	Tools: pack.Tools{
		Roles: map[string][]string{
			"lead":   {"kb_open_question", "kb_record_claim", "kb_list", "kb_prove_question"},
			"worker": {"kb_record_claim", "kb_list"},
		},
		Catalog: []string{"kb_open_question", "kb_record_claim", "kb_list", "kb_prove_question"},
	},
	Authorization: "Read only documents the operator supplied. Do not fetch anything.",
	Methodology:   "## Document rules\n- Quote the document exactly. A quote is the only receipt.",
	LocatorHint:   "the section or page the claim is about",
}
