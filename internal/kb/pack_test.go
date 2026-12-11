package kb

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/pack/packtest"
)

// The pack's ProofCapable flag is load-bearing, not decoration: over the same
// tool code, one provenance closes a question and another is refused. Mutation:
// flip the flag in the documents pack and one half of this test fails.
func TestProofCapabilityFollowsThePack(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(packtest.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))

	recordOutput(t, db, "th", "retention: 90 days")
	if out, isErr := call(t, ts["kb_open_question"], `{"text":"What is the retention period?"}`); isErr {
		t.Fatalf("open question: %s", out)
	}
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"retention is 90 days","confidence":"observed","source":"quote","address":"p.3","evidence":"retention: 90 days"}`); isErr {
		t.Fatalf("a quoted claim must be recordable: %s", out)
	}
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"90 days"}`); isErr {
		t.Fatalf("a proof-capable provenance must close the question: %s", out)
	}

	if out, isErr := call(t, ts["kb_open_question"], `{"text":"What does the document itself assert?"}`); isErr {
		t.Fatalf("open question: %s", out)
	}
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the document asserts 90 days","confidence":"observed","source":"document_text","evidence":"retention: 90 days"}`); isErr {
		t.Fatalf("document_text is recordable, it just cannot prove: %s", out)
	}
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":2,"claim_ids":[2],"answer":"90 days"}`)
	if !isErr || !strings.Contains(out, "refused") || !strings.Contains(out, "document_text") {
		t.Fatalf("a non-proof provenance must be refused by name, got isErr=%v %q", isErr, out)
	}
	if g, _ := db.Question("ws", 2); g.Status == "proven" {
		t.Fatal("a document_text claim closed a question")
	}
}

// The core no longer knows THESEUS's words: over the documents pack, a THESEUS
// source is not just meaningless, it is rejected.
func TestToolsRejectAnotherPacksVocabulary(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(packtest.Pack, db, Scope{ProjectID: "ws"}, false, nil, nil))
	out, isErr := call(t, ts["kb_record_claim"], `{"claim":"x","confidence":"inferred","source":"decompiler","source_ref":"target.bin","address":"0x1"}`)
	if !isErr {
		t.Fatalf("a pack without decompiler must reject it, got %q", out)
	}
	if !strings.Contains(out, "quote") {
		t.Fatalf("the refusal must name this pack's vocabulary: %q", out)
	}
}

// The schemas advertise the pack's vocabularies. A documents pack whose tools
// still offer THESEUS's sources is the seam failing, whatever the Go types say.
func TestToolSchemasAdvertiseThePack(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(packtest.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))

	schema := func(name string) string {
		b, err := json.Marshal(ts[name].InputSchema())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	claim := schema("kb_record_claim")
	if !strings.Contains(claim, "document_text") || !strings.Contains(claim, "quote") {
		t.Fatalf("source enum does not follow the pack: %s", claim)
	}
	if strings.Contains(claim, "decompiler") || strings.Contains(claim, "binary_text") {
		t.Fatalf("source enum still advertises THESEUS's vocabulary: %s", claim)
	}
	if desc := ts["kb_record_claim"].Description(); !strings.Contains(desc, "quoted text") {
		t.Fatalf("the description does not explain this pack's sources: %s", desc)
	}

	cover := schema("kb_record_coverage")
	if !strings.Contains(cover, "absent") || strings.Contains(cover, "no_issue_found") {
		t.Fatalf("outcome enum does not follow the pack: %s", cover)
	}

	finding := schema("kb_report_finding")
	if !strings.Contains(finding, "minor") || strings.Contains(finding, "critical") {
		t.Fatalf("assessment scale does not follow the pack: %s", finding)
	}
	if out, isErr := call(t, ts["kb_report_finding"], `{"title":"t","severity":"critical","summary":"s","claim_ids":[1]}`); !isErr || !strings.Contains(out, "minor") {
		t.Fatalf("a THESEUS severity must be refused naming this pack's scale, got %q", out)
	}
}
