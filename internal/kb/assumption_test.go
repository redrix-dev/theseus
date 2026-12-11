package kb

import (
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/store"
)

// An operator claim rests on an operator-supplied acquisition, and an
// acquisition is not evidence by presence: the claim must locate a verified
// selection in the artifact's stored content. A digest identifies content; it
// does not show what in the content supports the claim. Mutation: let artifact
// presence satisfy the rule and the hash-only half passes falsely.
func TestOperatorClaimNeedsVerifiedArtifactSelection(t *testing.T) {
	db, dir := openDBAt(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))

	if out, isErr := call(t, ts["kb_open_question"], `{"text":"Which driver services the device?"}`); isErr {
		t.Fatalf("open question: %s", out)
	}
	// The operator's word, no artifact: recordable, not provable.
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the crew version is 1.0.82.0","confidence":"observed","source":"operator","evidence":"version: 1.0.82.0"}`); isErr {
		t.Fatalf("operator claim is recordable: %s", out)
	}
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"1.0.82.0"}`)
	if !isErr || !strings.Contains(out, "artifact") {
		t.Fatalf("an operator claim without an artifact must be refused, got isErr=%v %q", isErr, out)
	}

	// A hash-only attachment identifies content; it cannot locate a selection.
	if err := db.AddArtifact(&store.Artifact{ProjectID: "ws", ClaimID: 1, SHA256: strings.Repeat("ab", 32), Name: "version.txt", Origin: "hash"}); err != nil {
		t.Fatal(err)
	}
	out, isErr = call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"1.0.82.0"}`)
	if !isErr || !strings.Contains(out, "does not supply a verified selection") {
		t.Fatalf("a hash-only artifact must not prove a content claim, got isErr=%v %q", isErr, out)
	}

	// The uploaded file is an acquisition; the quoted selection verifies in it.
	attachTextArtifact(t, db, dir, "ws", 1, "version.txt", "version: 1.0.82.0\n")
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"1.0.82.0"}`); isErr {
		t.Fatalf("an operator claim with a verified artifact selection must prove: %s", out)
	}
	if f, _ := db.Claim("ws", 1); f.EvidenceKind != "artifact" || !f.EvidenceVerified {
		t.Fatalf("the artifact selection was not stamped: %+v", f)
	}
	if g, _ := db.Question("ws", 1); len(g.ProofEvidence) != 1 || g.ProofEvidence[0].Kind != "artifact" || g.ProofEvidence[0].ArtifactID == 0 {
		t.Fatalf("the proof must preserve the artifact acquisition: %+v", g.ProofEvidence)
	}
}

// A required artifact must supply the selection, not merely exist. This claim's
// quote is in recorded output, but the pack says operator claims rest on an
// operator-supplied acquisition; a hash-only attachment cannot verify a
// content claim. Mutation: drop the FromArtifact check and the hash-only proof
// passes on the recorded quote while the artifact is decorative.
func TestArtifactRequirementNeedsTheArtifactToSupplyTheSelection(t *testing.T) {
	db := openDB(t)
	recordOutput(t, db, "th", "sc qc whoami: START_TYPE : AUTO_START")
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))
	call(t, ts["kb_open_question"], `{"text":"Does the service start automatically?"}`)
	call(t, ts["kb_record_claim"], `{"claim":"the service starts automatically","confidence":"observed","source":"operator","evidence":"sc qc whoami: START_TYPE : AUTO_START"}`)

	if err := db.AddArtifact(&store.Artifact{ProjectID: "ws", ClaimID: 1, SHA256: strings.Repeat("ab", 32), Name: "service.txt", Origin: "hash"}); err != nil {
		t.Fatal(err)
	}
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"yes"}`)
	if !isErr || !strings.Contains(out, "does not supply a verified selection") {
		t.Fatalf("an artifact that supplies no selection must not satisfy the requirement, got isErr=%v %q", isErr, out)
	}
}

// A digest-shaped proposition is the one thing a hash-only artifact can prove:
// the evidence cites the digest, and equality is the comparison.
func TestHashOnlyArtifactProvesADigestClaim(t *testing.T) {
	db := openDB(t)
	sha := strings.Repeat("ab", 32)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))
	call(t, ts["kb_open_question"], `{"text":"What is the artifact's sha256?"}`)
	call(t, ts["kb_record_claim"], `{"claim":"the evidence file's sha256 is `+sha+`","confidence":"observed","source":"operator","evidence":"sha256:`+sha+`"}`)
	if err := db.AddArtifact(&store.Artifact{ProjectID: "ws", ClaimID: 1, SHA256: sha, Name: "evidence.bin", Origin: "hash"}); err != nil {
		t.Fatal(err)
	}
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"`+sha+`"}`); isErr {
		t.Fatalf("a digest claim must prove against the attached digest: %q", out)
	}
}

// A claim whose evidence quotes this thread's recorded output needs no
// attachment: the harness has the receipt already. The acquisition is the
// probe, so the provenance is the mechanism's, not the operator's.
func TestRecordedOutputIsItsOwnReceipt(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))
	ev := store.Event{ThreadID: "th", Kind: "tool_result", Payload: []byte(`{"text":"CorsairLLAccess64.sys  1.0.82.0","chars":30}`)}
	if err := db.AddEvent(&ev); err != nil {
		t.Fatal(err)
	}
	if out, isErr := call(t, ts["kb_open_question"], `{"text":"Which version is installed?"}`); isErr {
		t.Fatalf("open question: %s", out)
	}
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the installed version is 1.0.82.0","confidence":"observed","source":"dynamic","evidence":"CorsairLLAccess64.sys  1.0.82.0"}`); isErr {
		t.Fatalf("record: %s", out)
	}
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"1.0.82.0"}`); isErr {
		t.Fatalf("a quote the harness recorded must verify: %s", out)
	}
}

// An assumed claim never proves, whatever else it carries, and the tag is only
// available to the operator's own claims.
func TestAssumedClaimsNeverProve(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"a standard user cannot open the device","confidence":"inferred","source":"operator","assumed":"assumed_false","assumed_reason":"the token gate was read but the device ACL was not"}`); isErr {
		t.Fatalf("record assumption: %s", out)
	}
	// Even as an observed claim with a verified quote, the tag stands.
	ev := store.Event{ThreadID: "th", Kind: "tool_result", Payload: []byte(`{"text":"IoCreateDevice(...)","chars":18}`)}
	if err := db.AddEvent(&ev); err != nil {
		t.Fatal(err)
	}
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the device is created","confidence":"observed","source":"operator","evidence":"IoCreateDevice(...)","assumed":"assumed_true","assumed_reason":"operator belief"}`); isErr {
		t.Fatalf("record assumption: %s", out)
	}
	if out, isErr := call(t, ts["kb_open_question"], `{"text":"Who can open the device?"}`); isErr {
		t.Fatalf("open question: %s", out)
	}
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[2],"answer":"the device is created"}`)
	if !isErr || !strings.Contains(out, "assumed_true") {
		t.Fatalf("an assumed claim must be refused by name, got isErr=%v %q", isErr, out)
	}
	if g, _ := db.Question("ws", 1); g.Status == "proven" {
		t.Fatal("an assumed claim closed a question")
	}
}

func TestAssumptionTagsAreValidated(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th"}, true, nil, nil))
	for _, args := range []string{
		`{"claim":"x","confidence":"inferred","source":"operator","assumed":"assumed_true"}`,                                                                                 // no reason
		`{"claim":"x","confidence":"inferred","source":"operator","assumed_reason":"because"}`,                                                                               // reason, no tag
		`{"claim":"x","confidence":"inferred","source":"operator","assumed":"probably","assumed_reason":"r"}`,                                                                // bad tag
		`{"claim":"x","confidence":"inferred","source":"reasoning","assumed":"assumed_true","assumed_reason":"r"}`,                                                           // not operator
		`{"claim":"x","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x1","evidence":"e","assumed":"assumed_true","assumed_reason":"r"}`, // not operator
	} {
		if out, isErr := call(t, ts["kb_record_claim"], args); !isErr {
			t.Fatalf("should reject %s, got %q", args, out)
		}
	}
}

// 5d (U3): a refusal is recorded on the question, so the vector planner can
// read it. Mutation: drop the SetQuestionRefusal call and this fails.
func TestRefusalIsRecordedOnTheQuestion(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))
	if out, isErr := call(t, ts["kb_open_question"], `{"text":"Who can open the device?"}`); isErr {
		t.Fatalf("open question: %s", out)
	}
	// An inferred claim cannot prove: the refusal must be stored, not only
	// returned.
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"only admins","confidence":"inferred","source":"reasoning"}`); isErr {
		t.Fatalf("record: %s", out)
	}
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"admins"}`); !isErr {
		t.Fatalf("an inferred claim must not prove: %q", out)
	}
	q, err := db.Question("ws", 1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(q.LastRefusal, "refused") {
		t.Fatalf("the refusal was not recorded: %q", q.LastRefusal)
	}
}
