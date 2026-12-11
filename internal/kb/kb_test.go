package kb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/tool"

	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
	"github.com/redrix-dev/theseus/internal/store"
)

func openDB(t *testing.T) *store.DB {
	db, _ := openDBAt(t)
	return db
}

// openDBAt also returns the data directory, where artifact blobs live.
func openDBAt(t *testing.T) (*store.DB, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, dir
}

// recordOutput appends a tool_result to a thread: the acquisition an evidence
// selection is checked against.
func recordOutput(t *testing.T, db *store.DB, threadID string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		payload, _ := json.Marshal(map[string]any{"text": text})
		if err := db.AddEvent(&store.Event{ThreadID: threadID, Kind: "tool_result", Payload: payload}); err != nil {
			t.Fatal(err)
		}
	}
}

// attachTextArtifact stores text content as the artifact blob and attaches it
// to the claim, so the text comparator has a real acquisition to check.
func attachTextArtifact(t *testing.T, db *store.DB, dir string, projectID string, claimID int64, name, content string) {
	t.Helper()
	attachArtifact(t, db, dir, projectID, claimID, name, "text/plain", []byte(content))
}

// attachArtifact stores content as the artifact blob and attaches it to the
// claim with a declared media type.
func attachArtifact(t *testing.T, db *store.DB, dir, projectID string, claimID int64, name, mediaType string, content []byte) {
	t.Helper()
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	if err := os.MkdirAll(filepath.Join(dir, "artifacts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "artifacts", sha), content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := db.AddArtifact(&store.Artifact{ProjectID: projectID, ClaimID: claimID, SHA256: sha, Size: int64(len(content)), Name: name, MediaType: mediaType, Origin: "upload"}); err != nil {
		t.Fatal(err)
	}
}

func byName(ts []tool.CoreTool) map[string]tool.CoreTool {
	m := map[string]tool.CoreTool{}
	for _, t := range ts {
		m[t.Name()] = t
	}
	return m
}

func call(t *testing.T, tl tool.CoreTool, args string) (string, bool) {
	t.Helper()
	res, err := tl.Call(context.Background(), json.RawMessage(args), &tool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	return b.String(), res.IsError
}

// The proof rule, exercised through the tools the model calls.
func TestProveQuestionEnforcesProofRule(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))

	recordOutput(t, db, "th", "buf[i] ^= key[i % 16];")
	if out, isErr := call(t, ts["kb_open_question"], `{"text":"Which function decrypts the config?"}`); isErr {
		t.Fatalf("open question: %s", out)
	}
	claims := []struct {
		args string
	}{
		{`{"claim":"FUN_1 decrypts the config","confidence":"inferred","source":"decompiler","source_ref":"target.bin","address":"0x1"}`},                                                         // 1 inferred
		{`{"claim":"FUN_2 is the decryptor, per its log string","confidence":"observed","source":"binary_text","evidence":"\"decrypting config\""}`},                                              // 2 binary_text
		{`{"claim":"FUN_3 XORs the config blob with key at 0x4000","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x3","evidence":"buf[i] ^= key[i % 16];"}`}, // 3 good
	}
	for _, f := range claims {
		if out, isErr := call(t, ts["kb_record_claim"], f.args); isErr {
			t.Fatalf("record claim: %s", out)
		}
	}

	for _, c := range []struct {
		claim int
		want  string
	}{{1, "inferred"}, {2, "binary_text"}} {
		out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[`+string(rune('0'+c.claim))+`],"answer":"a"}`)
		if !isErr || !strings.Contains(out, "refused") || !strings.Contains(out, c.want) {
			t.Fatalf("claim %d should be refused mentioning %q, got isErr=%v %q", c.claim, c.want, isErr, out)
		}
		if g, _ := db.Question("ws", 1); g.Status != "open" {
			t.Fatalf("question closed by claim %d", c.claim)
		}
	}

	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[3],"answer":"FUN_3"}`); isErr {
		t.Fatalf("observed decompiler claim should prove the question: %s", out)
	}
	g, _ := db.Question("ws", 1)
	if g.Status != "proven" || len(g.ProofClaims) != 1 || g.ProofClaims[0] != 3 || g.Answer != "FUN_3" {
		t.Fatalf("question not proven by claim 3: %+v", g)
	}
}

func TestRecordClaimRejectsDishonestLabels(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws"}, false, nil, nil))
	for _, args := range []string{
		`{"claim":"x","confidence":"observed","source":"decompiler","source_ref":"target.bin"}`,                                       // observed without evidence
		`{"claim":"x","confidence":"observed","source":"reasoning","evidence":"e"}`,                                                   // reasoning is never observed
		`{"claim":"x","confidence":"certain","source":"decompiler","source_ref":"target.bin","evidence":"e"}`,                         // unknown confidence
		`{"claim":"x","confidence":"inferred","source":"vibes"}`,                                                                      // unknown source
		`{"claim":"x","confidence":"inferred","source":"decompiler","source_ref":"target.bin","address":"0x1","derived_from":[99]}`,   // missing parent
		`{"claim":"entry calls FUN_1","confidence":"observed","source":"decompiler","source_ref":"target.bin","evidence":"FUN_1();"}`, // code claim with no address
	} {
		if out, isErr := call(t, ts["kb_record_claim"], args); !isErr {
			t.Fatalf("should reject %s, got %q", args, out)
		}
	}
	if fs, _ := db.Claims("ws", ""); len(fs) != 0 {
		t.Fatalf("rejected claims were stored: %+v", fs)
	}
	if _, ok := ts["kb_prove_question"]; ok {
		t.Fatal("workers must not get kb_prove_question")
	}
}

// The second real run closed "what does entry call, what does each do, name
// them" with one claim about a callee. Quality checks passed; relevance was
// never checked. The reviewer is the gate for that.
func TestProveQuestionNeedsReviewerAgreement(t *testing.T) {
	db := openDB(t)
	var seen struct {
		question string
		answer   string
		claims   int
	}
	verdict := struct {
		ok      bool
		missing string
		err     error
	}{false, "nothing shows the functions were named", nil}
	review := func(_ context.Context, g store.Question, answer string, claims []store.Claim, coverage []store.Coverage) (bool, string, error) {
		seen.question, seen.answer, seen.claims = g.Text, answer, len(claims)
		return verdict.ok, verdict.missing, verdict.err
	}
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, review))
	recordOutput(t, db, "th", "FUN_2();")
	call(t, ts["kb_open_question"], `{"text":"What does entry call? Name them."}`)
	call(t, ts["kb_record_claim"], `{"claim":"entry calls FUN_2","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x1","evidence":"FUN_2();"}`)
	call(t, ts["kb_record_claim"], `{"claim":"FUN_2 builds the device","confidence":"inferred","source":"decompiler","source_ref":"target.bin","address":"0x2"}`)

	// Any cited claim that fails the proof rule refuses the whole proof, and
	// the reviewer is never asked.
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1,2],"answer":"entry calls FUN_2"}`); !isErr || !strings.Contains(out, "inferred") || seen.claims != 0 {
		t.Fatalf("an inferred claim among the proof must refuse before review: %q (reviewer saw %d claims)", out, seen.claims)
	}
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"entry calls FUN_2"}`)
	if !isErr || !strings.Contains(out, "named") {
		t.Fatalf("reviewer refusal not passed back: %q", out)
	}
	if g, _ := db.Question("ws", 1); g.RefusalTrace == nil || g.RefusalTrace.Stage != "review" ||
		len(g.RefusalTrace.Issues) != 1 || g.RefusalTrace.Issues[0].Message != verdict.missing {
		t.Fatalf("reviewer refusal trace: %+v", g.RefusalTrace)
	}
	if seen.question != "What does entry call? Name them." || seen.answer != "entry calls FUN_2" || seen.claims != 1 {
		t.Fatalf("reviewer got the wrong inputs: %+v", seen)
	}
	verdict.ok, verdict.err = false, context.DeadlineExceeded
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"x"}`); !isErr || !strings.Contains(out, "could not run") {
		t.Fatalf("a failed review must refuse, got %q", out)
	}
	if g, _ := db.Question("ws", 1); g.Status != "open" {
		t.Fatal("question closed despite refusals")
	}
	verdict.ok, verdict.err = true, nil
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"entry calls FUN_2"}`); isErr {
		t.Fatalf("approved proof refused: %q", out)
	}
	if g, _ := db.Question("ws", 1); g.Status != "proven" || g.Answer != "entry calls FUN_2" {
		t.Fatalf("question not closed with answer: %+v", g)
	}
}

func TestRecordClaimReportsEveryProblemAtOnce(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws"}, false, nil, nil))
	out, isErr := call(t, ts["kb_record_claim"], `{"claim":"entry calls FUN_1","confidence":"observed","source":"decompiler","source_ref":"target.bin"}`)
	if !isErr || !strings.Contains(out, "evidence") || !strings.Contains(out, "address") {
		t.Fatalf("both missing evidence and missing address must be reported in one reply: %q", out)
	}
}

// The case layer (ARTEX's task): a run's questions and coverage attach to the
// objective the engine stamps into Scope, so work separates even inside a
// thread that carries several operator requests. kb_list groups by objective.
func TestQuestionsAndCoverageAttachToTheObjective(t *testing.T) {
	db := openDB(t)
	if err := db.AddObjective(&store.Objective{ProjectID: "ws", ThreadID: "th", RunID: "r1", Title: "the port question"}); err != nil {
		t.Fatal(err)
	}
	sc := Scope{ProjectID: "ws", ThreadID: "th", ObjectiveID: 1, Agent: "lead"}
	ts := byName(Tools(reveng.Pack, db, sc, true, nil, nil))
	if out, isErr := call(t, ts["kb_open_question"], `{"text":"Which functions execute raw I/O?"}`); isErr {
		t.Fatalf("open question: %s", out)
	}
	if out, isErr := call(t, ts["kb_record_coverage"], `{"surface":"0x140002078","outcome":"examined","note":"disassembled in full"}`); isErr {
		t.Fatalf("coverage: %s", out)
	}
	g, _ := db.Question("ws", 1)
	if g.ObjectiveID != 1 {
		t.Fatalf("question not attached to objective 1: %+v", g)
	}
	cov, _ := db.CoverageList("ws")
	if len(cov) != 1 || cov[0].ObjectiveID != 1 {
		t.Fatalf("coverage not attached to objective 1: %+v", cov)
	}
	// A second objective, same thread: its questions land under it, not objective 1.
	if err := db.AddObjective(&store.Objective{ProjectID: "ws", ThreadID: "th", RunID: "r2", Title: "the follow-up"}); err != nil {
		t.Fatal(err)
	}
	ts2 := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", ObjectiveID: 2, Agent: "lead"}, true, nil, nil))
	call(t, ts2["kb_open_question"], `{"text":"Where does the port number come from?"}`)
	if g2, _ := db.Question("ws", 2); g2.ObjectiveID != 2 {
		t.Fatalf("second question not attached to objective 2: %+v", g2)
	}
	// kb_list renders the objectives with their questions; an unattached question is legacy.
	out, _ := call(t, ts["kb_list"], `{}`)
	for _, want := range []string{"objective 1", "the port question", "Which functions execute raw I/O?", "objective 2", "the follow-up"} {
		if !strings.Contains(out, want) {
			t.Fatalf("kb_list must show %q:\n%s", want, out)
		}
	}
}

// The finding object: a disclosure bound to receipts. Creation enforces
// the same rule as kb_prove_question — observed claims with evidence, never
// binary_text, repro quotes machine-checked — and the lifecycle is
// operator-owned. The report export must carry the verbatim quotes.
func TestReportFindingEnforcesReceipts(t *testing.T) {
	db := openDB(t)
	sc := Scope{ProjectID: "ws", ThreadID: "th", ObjectiveID: 1, Agent: "lead"}
	ts := byName(Tools(reveng.Pack, db, sc, true, nil, nil))
	if _, ok := ts["kb_report_finding"]; !ok {
		t.Fatal("kb_report_finding must be a lead tool")
	}
	if _, ok := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws"}, false, nil, nil))["kb_report_finding"]; ok {
		t.Fatal("workers must not get kb_report_finding")
	}

	// A verified observed claim to cite.
	ev := store.Event{ThreadID: "th", Kind: "tool_result", Payload: []byte(`{"id":"t1","is_error":false,"text":"uVar5 = IoCreateDevice(lVar1,0,local_48,0x22,0,'\\0',&DAT_140004270);","chars":74}`)}
	if err := db.AddEvent(&ev); err != nil {
		t.Fatal(err)
	}
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"FUN_14000231c creates the device","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x14000231c","evidence":"IoCreateDevice(lVar1,0,local_48,0x22,0,'\\0',&DAT_140004270);"}`); isErr {
		t.Fatalf("record claim: %s", out)
	}
	// An inferred claim, refused as a finding citation.
	call(t, ts["kb_record_claim"], `{"claim":"FUN_14000231c is the driver init","confidence":"inferred","source":"reasoning"}`)

	for _, c := range []struct {
		name string
		args string
		want string
	}{
		{"inferred claim cited", `{"title":"x","summary":"s","claim_ids":[2]}`, "inferred"},
		{"bad repro quote", `{"title":"x","summary":"s","claim_ids":[1],"repro":[{"action":"run","observed":"output that never happened"}]}`, "repro step 1"},
		{"no claims", `{"title":"x","summary":"s","claim_ids":[]}`, "at least one cited claim"},
	} {
		if out, isErr := call(t, ts["kb_report_finding"], c.args); !isErr || !strings.Contains(out, c.want) {
			t.Fatalf("%s should refuse mentioning %q, got %q", c.name, c.want, out)
		}
	}
	if fs, _ := db.Assertions("ws"); len(fs) != 0 {
		t.Fatalf("refused findings were stored: %+v", fs)
	}

	// The passing case: verified claim, verified repro quote.
	out, isErr := call(t, ts["kb_report_finding"], `{"title":"Signed driver creates a device object","assessment":"low","summary":"The driver init path creates the control device via IoCreateDevice.","claim_ids":[1],"repro":[{"action":"read the init path","observed":"IoCreateDevice(lVar1,0,local_48,0x22,0,'\\0',&DAT_140004270);"}]}`)
	if isErr {
		t.Fatalf("valid finding refused: %s", out)
	}
	fs, _ := db.Assertions("ws")
	if len(fs) != 1 || fs[0].Status != "candidate" || fs[0].Assessment != "low" || fs[0].ObjectiveID != 1 || len(fs[0].Repro) != 1 || !fs[0].Repro[0].Verified {
		t.Fatalf("finding stored wrong: %+v", fs)
	}

	// The lifecycle is operator-owned.
	if err := db.SetAssertionStatus("ws", 1, "accepted", reveng.Pack.AssertionStatuses); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAssertionStatus("ws", 1, "bogus", reveng.Pack.AssertionStatuses); err == nil {
		t.Fatal("an unknown status must be refused")
	}
	f1, err := db.Assertion("ws", 1)
	if err != nil {
		t.Fatal(err)
	}

	// The report export carries the receipt.
	doc, err := Report(reveng.Pack, db, "ws", f1)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[LOW] Signed driver creates a device object", "**Status:** accepted", "IoCreateDevice(lVar1,0,local_48,0x22,0", "quote verified against recorded tool output", "1. **read the init path**", "## Corroboration", "**source** 1"} {
		if !strings.Contains(doc, want) {
			t.Fatalf("report must contain %q:\n%s", want, doc)
		}
	}
}

// Qualification: a code claim names the artifact it is about. Without it the
// source dimension of independence is not computable — every claim would be a
// source of its own — so the pack's provenance refuses claims that omit it.
// Two claims recorded under one source_ref are one source.
func TestCodeClaimRequiresSourceReference(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))

	for _, args := range []string{
		`{"claim":"entry calls FUN_1","confidence":"observed","source":"decompiler","address":"0x1","evidence":"FUN_1();"}`,
		`{"claim":"entry is a wrapper","confidence":"inferred","source":"disassembly","address":"0x1"}`,
	} {
		if out, isErr := call(t, ts["kb_record_claim"], args); !isErr || !strings.Contains(out, "source_ref is required") {
			t.Fatalf("a code claim without source_ref must be refused, got isErr=%v %q", isErr, out)
		}
	}
	// Provenance without the flag is unaffected: operator claims need no
	// source reference.
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"ships as a service","confidence":"inferred","source":"operator","environment":"default install"}`); isErr {
		t.Fatalf("operator claim should not need source_ref: %q", out)
	}

	// One artifact, two quotes: one source ref, recorded on both.
	for _, args := range []string{
		`{"claim":"entry calls FUN_1","confidence":"observed","source":"decompiler","source_ref":"whoami.exe sha256:abc123","address":"0x1","evidence":"FUN_1();"}`,
		`{"claim":"entry calls FUN_2","confidence":"observed","source":"decompiler","source_ref":"whoami.exe sha256:abc123","address":"0x1","evidence":"FUN_2();"}`,
	} {
		if out, isErr := call(t, ts["kb_record_claim"], args); isErr {
			t.Fatalf("claim with source_ref rejected: %q", out)
		}
	}
	f2, _ := db.Claim("ws", 2)
	f3, _ := db.Claim("ws", 3)
	if f2.Qualifier.SourceRef != "whoami.exe sha256:abc123" || f2.Qualifier.SourceRef != f3.Qualifier.SourceRef {
		t.Fatalf("claims about one artifact must share source_ref: %q / %q", f2.Qualifier.SourceRef, f3.Qualifier.SourceRef)
	}
	listOut, _ := call(t, ts["kb_list"], `{}`)
	if !strings.Contains(listOut, "src=whoami.exe sha256:abc123") {
		t.Fatalf("kb_list must show the source reference:\n%s", listOut)
	}
}

// A claim recorded before the source rule cannot evade it: CheckProof applies
// the pack's RequiresSource at proof time, not only at record time. Mutation:
// remove the CheckProof branch and the old claim closes the question.
func TestProofRequiresSourceReference(t *testing.T) {
	db := openDB(t)
	recordOutput(t, db, "th", "FUN_1();")
	old := store.Claim{ProjectID: "ws", ThreadID: "th", Claim: "entry calls FUN_1",
		Confidence: "observed", Source: "decompiler", Address: "0x1", Evidence: "FUN_1();"}
	if err := db.AddClaim(&old); err != nil {
		t.Fatal(err)
	}
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))
	call(t, ts["kb_open_question"], `{"text":"What does entry call?"}`)
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"FUN_1"}`)
	if !isErr || !strings.Contains(out, "needs a source reference") {
		t.Fatalf("a code claim without source_ref must not prove: %q", out)
	}
	if g, _ := db.Question("ws", 1); g.Status != "open" {
		t.Fatalf("the old claim closed the question: %+v", g)
	}
	// The honest migration: record the proposition again with its artifact.
	call(t, ts["kb_record_claim"], `{"claim":"entry calls FUN_1","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x1","evidence":"FUN_1();"}`)
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[2],"answer":"FUN_1"}`); isErr {
		t.Fatalf("a claim with source_ref should prove: %q", out)
	}
}

// Conflicts are records, not verdicts: two claims that disagree under the same
// conditions block each other from proving until the operator resolves it.
// Mutation: drop the CheckProof branch and the first proof succeeds.
func TestOpenConflictBlocksProofUntilResolved(t *testing.T) {
	db := openDB(t)
	sc := Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}
	agree := func(context.Context, store.Question, string, []store.Claim, []store.Coverage) (bool, string, error) {
		return true, "", nil
	}
	ts := byName(Tools(reveng.Pack, db, sc, true, nil, agree))

	recordOutput(t, db, "th", "mov byte ptr [DAT_140005730], 1", "mov byte ptr [DAT_140005730], 0")
	call(t, ts["kb_open_question"], `{"text":"Is the diagnostic flag set at rest?"}`)
	for _, args := range []string{
		`{"claim":"the flag at 0x140005730 is set on load","confidence":"observed","source":"decompiler","source_ref":"t.bin","address":"0x140005730","evidence":"mov byte ptr [DAT_140005730], 1"}`,
		`{"claim":"the flag at 0x140005730 is cleared on load","confidence":"observed","source":"disassembly","source_ref":"t.bin","address":"0x140005730","evidence":"mov byte ptr [DAT_140005730], 0"}`,
	} {
		if out, isErr := call(t, ts["kb_record_claim"], args); isErr {
			t.Fatalf("claim rejected: %q", out)
		}
	}

	// Bad conflicts are refused: same claim twice, unknown resolution.
	if out, isErr := call(t, ts["kb_record_conflict"], `{"subject":"the flag","claim_a":1,"claim_b":1}`); !isErr {
		t.Fatalf("a claim cannot conflict with itself: %q", out)
	}
	if out, isErr := call(t, ts["kb_record_conflict"], `{"subject":"the flag at 0x140005730","claim_a":1,"claim_b":2,"reason":"one reads load, the other reads unload"}`); isErr {
		t.Fatalf("conflict rejected: %q", out)
	}

	// Either party is blocked, by name.
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"the flag is set"}`)
	if !isErr || !strings.Contains(out, "party to open conflict 1") || !strings.Contains(out, "the flag at 0x140005730") {
		t.Fatalf("an open conflict must refuse the proof by name: %q", out)
	}
	g, err := db.Question("ws", 1)
	if err != nil || g.Status != "open" {
		t.Fatalf("question closed on a conflicted claim: %+v", g)
	}
	trace := g.RefusalTrace
	if trace == nil || trace.Stage != "evidence" || trace.RecordedAt == 0 ||
		len(trace.ClaimIDs) != 1 || trace.ClaimIDs[0] != 1 ||
		len(trace.Issues) != 1 || trace.Issues[0].ClaimID != 1 || trace.Issues[0].ConflictID != 1 {
		t.Fatalf("conflict trace did not preserve the recorded links: %+v", trace)
	}

	// remains_open records the judgement and keeps blocking.
	if out, isErr := call(t, ts["kb_resolve_conflict"], `{"conflict_id":1,"resolution":"remains_open","reason":"both reads are real; the value depends on runtime state"}`); isErr || !strings.Contains(out, "stays open") {
		t.Fatalf("remains_open should record and keep blocking: %q", out)
	}
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"the flag is set"}`); !isErr {
		t.Fatalf("a conflict that remains open must still refuse: %q", out)
	}

	// conditions_differ reconciles both; then the claim can prove.
	if out, isErr := call(t, ts["kb_resolve_conflict"], `{"conflict_id":1,"resolution":"conditions_differ","reason":"claim 1 is the load path, claim 2 the unload path (0x140006010)"}`); isErr {
		t.Fatalf("resolve: %q", out)
	}
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"the flag is set on load"}`); isErr {
		t.Fatalf("resolved conflict must unblock the proof: %q", out)
	}
	if g, _ := db.Question("ws", 1); g.Status != "proven" {
		t.Fatalf("question not proven after resolution: %+v", g)
	}
}

// Supersession is an explicit edge, not recency: the newer claim names the
// older one and says what changed; the old row is untouched and stays citable.
// The current set for a subject follows the edges. Mutation: let "newest id
// per subject" decide and the explicitly superseded claim reappears below.
func TestSupersessionIsExplicitAndCurrentSetFollowsIt(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))

	for _, args := range []string{
		`{"claim":"the flag at 0x1 defaults to 1","confidence":"observed","source":"decompiler","source_ref":"t.bin","address":"0x1","environment":"build A","evidence":"mov [0x1], 1"}`,
		`{"claim":"the flag at 0x2 defaults to 0","confidence":"observed","source":"decompiler","source_ref":"t.bin","address":"0x2","environment":"build A","evidence":"mov [0x2], 0"}`,
	} {
		if out, isErr := call(t, ts["kb_record_claim"], args); isErr {
			t.Fatalf("claim rejected: %q", out)
		}
	}

	// An edge without a reason is half-applied; a copy with an edge is not an
	// update.
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the flag at 0x1 defaults to 1 on load","confidence":"observed","source":"decompiler","source_ref":"t.bin","address":"0x1","supersedes":[2]}`); !isErr || !strings.Contains(out, "supersede_reason") {
		t.Fatalf("supersession without a reason must be refused: %q", out)
	}
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the flag at 0x2 defaults to 0","confidence":"observed","source":"decompiler","source_ref":"t.bin","address":"0x1","environment":"build A","supersedes":[2],"supersede_reason":"restating it"}`); !isErr || !strings.Contains(out, "restates claim 2") {
		t.Fatalf("a superseding copy must be refused: %q", out)
	}

	// The real update: different value, different build, explicit edge.
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the flag at 0x1 defaults to 1 on load","confidence":"observed","source":"decompiler","source_ref":"t.bin","address":"0x1","environment":"build B","evidence":"mov [0x1], 1","supersedes":[2],"supersede_reason":"build B changed the load default; the build A reading was 0"}`); isErr {
		t.Fatalf("supersession rejected: %q", out)
	}
	// A control claim on a subject of its own.
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the flag at 0x3 defaults to 1","confidence":"observed","source":"decompiler","source_ref":"t.bin","address":"0x3","environment":"build A","evidence":"mov [0x3], 1"}`); isErr {
		t.Fatalf("control claim rejected: %q", out)
	}

	// History is intact: the old rows are still there, unchanged.
	all, _ := db.Claims("ws", "")
	if len(all) != 4 {
		t.Fatalf("old claims must stay in the record: %+v", all)
	}
	if f1, err := db.Claim("ws", 1); err != nil || f1.Claim != "the flag at 0x1 defaults to 1" {
		t.Fatalf("the old claim was mutated: %+v %v", f1, err)
	}

	assertIDs := func(condition string, want []int64, label string) {
		t.Helper()
		cur, err := db.CurrentClaims("ws", condition)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]int64, len(cur))
		for i, f := range cur {
			got[i] = f.ID
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("%s: current set %v, want %v", label, got, want)
		}
	}
	// Claim 2 is superseded; claim 1 is older than the current claim 3 for
	// 0x1; claim 4 is current for its own subject.
	assertIDs("", []int64{3, 4}, "all conditions")
	assertIDs("build A", []int64{1, 4}, "build A")
	assertIDs("build B", []int64{3}, "build B")
}

// A changed artifact is a changed condition: the same proposition observed
// against a different source_ref is an update, not a copy. The same text under
// the same source and environment is a copy and is refused. Mutation: compare
// only the environment and the first case is refused.
func TestSupersessionCountsTheSourceReferenceAsCondition(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))
	call(t, ts["kb_record_claim"], `{"claim":"the driver starts automatically","confidence":"observed","source":"operator","source_ref":"driver-a.sys","environment":"build A","evidence":"start: auto"}`)
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the driver starts automatically","confidence":"observed","source":"operator","source_ref":"driver-b.sys","environment":"build A","supersedes":[1],"supersede_reason":"the artifact changed; driver-b.sys is the current build","evidence":"start: auto"}`); isErr {
		t.Fatalf("a changed source_ref is a changed condition: %q", out)
	}
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the driver starts automatically","confidence":"observed","source":"operator","source_ref":"driver-b.sys","environment":"build A","supersedes":[2],"supersede_reason":"restating it","evidence":"start: auto"}`); !isErr || !strings.Contains(out, "restates claim 2") {
		t.Fatalf("same text, source and environment must be refused as a copy: %q", out)
	}
}

// Conditions are captured from the project at open time; a successful proof
// snapshots the pack policy it was judged under. When the pack later gets
// stricter, old proofs still report the flags they were held to and new proofs
// are judged by the new ones. Mutation: drop the snapshot and the old proof
// cannot say what it was judged under.
func TestProofSnapshotsPackPolicyAndQuestionCondition(t *testing.T) {
	db := openDB(t)

	// The pack as it stood when the first proof was made: operator claims did
	// not need an attached artifact yet.
	relaxed := *reveng.Pack
	relaxed.Provenance = append([]pack.Provenance(nil), reveng.Pack.Provenance...)
	for i := range relaxed.Provenance {
		if relaxed.Provenance[i].ID == "operator" {
			relaxed.Provenance[i].RequiresArtifact = false
		}
	}

	sc := Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead", Condition: "whoami.exe v1.0.82, default install"}
	recordOutput(t, db, "th", "sc qc whoami: START_TYPE : AUTO_START")
	ts := byName(Tools(&relaxed, db, sc, true, nil, nil))
	call(t, ts["kb_open_question"], `{"text":"Does the service start automatically?"}`)
	call(t, ts["kb_record_claim"], `{"claim":"the service starts automatically","confidence":"observed","source":"operator","evidence":"sc qc whoami: START_TYPE : AUTO_START"}`)
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"yes, it auto-starts"}`); isErr {
		t.Fatalf("proof under the relaxed policy should pass: %q", out)
	}

	g1, _ := db.Question("ws", 1)
	if g1.Condition != "whoami.exe v1.0.82, default install" {
		t.Fatalf("question condition not captured from the project: %+v", g1)
	}
	if len(g1.ProofEvidence) != 1 || g1.ProofEvidence[0].Kind != "recorded" || g1.ProofEvidence[0].ReceiptID == 0 {
		t.Fatalf("the proof must preserve its evidence record: %+v", g1.ProofEvidence)
	}
	var pol store.ProofPolicy
	if err := json.Unmarshal([]byte(g1.ProofPolicy), &pol); err != nil || pol.Pack != "reveng" {
		t.Fatalf("proof policy not snapshotted: %q err=%v", g1.ProofPolicy, err)
	}
	op := store.ProvenancePolicy{}
	for _, s := range pol.Provenance {
		if s.ID == "operator" {
			op = s
		}
	}
	if op.RequiresArtifact {
		t.Fatalf("the old proof must report the policy it was judged under: %+v", pol)
	}

	// The pack tightens: operator claims now need an artifact. The same claim
	// cannot prove a new question, and the old proof still reports the old
	// policy.
	strict := byName(Tools(reveng.Pack, db, sc, true, nil, nil))
	call(t, strict["kb_open_question"], `{"text":"Is the service installed by default?"}`)
	out, isErr := call(t, strict["kb_prove_question"], `{"question_id":2,"claim_ids":[1],"answer":"yes"}`)
	if !isErr || !strings.Contains(out, "needs an attached artifact") {
		t.Fatalf("the stricter policy must refuse the new proof: %q", out)
	}
	g1, _ = db.Question("ws", 1)
	var pol2 store.ProofPolicy
	if err := json.Unmarshal([]byte(g1.ProofPolicy), &pol2); err != nil {
		t.Fatalf("the old proof's policy changed: %q", g1.ProofPolicy)
	}
	for _, s := range pol2.Provenance {
		if s.ID == "operator" && s.RequiresArtifact {
			t.Fatalf("history was rewritten by the pack change: %+v", pol2)
		}
	}
}

// Corroboration is a vector, never a total. The diagram case: three claims,
// one artifact (source), two mechanisms, two recorded outputs (acquisitions)
// reports 1 / 2 / 2. The third claim restates the first, so it inherits its
// receipt and contributes no mechanism of its own. Mutation: count distinct
// labels instead of components and the declared-dependency case below reads 2.
func TestCorroborationCountsEachDimensionSeparately(t *testing.T) {
	db := openDB(t)
	one := store.Qualifier{SourceRef: "whoami.exe sha256:abc"}
	c1 := store.Claim{ProjectID: "ws", ThreadID: "th", Claim: "the flag is set", Confidence: "observed",
		Source: "decompiler", Address: "0x1", Evidence: "mov [0x1],1", ReceiptID: 11, Qualifier: one}
	c2 := store.Claim{ProjectID: "ws", ThreadID: "th", Claim: "the flag is set (disassembly)", Confidence: "observed",
		Source: "disassembly", Address: "0x1", Evidence: "mov eax,[0x1]", ReceiptID: 12, Qualifier: one}
	for _, c := range []*store.Claim{&c1, &c2} {
		if err := db.AddClaim(c); err != nil {
			t.Fatal(err)
		}
	}
	c3 := store.Claim{ProjectID: "ws", ThreadID: "th", Claim: "the flag is set, restated", Confidence: "inferred",
		Source: "reasoning", DerivedFrom: []int64{c1.ID}}
	if err := db.AddClaim(&c3); err != nil {
		t.Fatal(err)
	}

	got, err := Corroborate(db, "ws", []store.Claim{c1, c2, c3})
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != 1 || got.Mechanism != 2 || got.Acquisition != 2 || len(got.Unresolved) != 0 {
		t.Fatalf("the diagram case must report 1/2/2, got %+v", got)
	}

	// A restatement with no acquisition of its own inherits; if its ancestry is
	// missing, the affected comparisons are unresolved rather than counted.
	orphan := store.Claim{ProjectID: "ws", ThreadID: "th", Claim: "orphan", Confidence: "inferred",
		Source: "reasoning", DerivedFrom: []int64{99999}}
	if err := db.AddClaim(&orphan); err != nil {
		t.Fatal(err)
	}
	got, _ = Corroborate(db, "ws", []store.Claim{orphan})
	for _, dim := range []string{"source", "mechanism", "acquisition"} {
		if !contains(got.Unresolved, dim) {
			t.Fatalf("a missing derivation must leave %s unresolved, got %+v", dim, got)
		}
	}
}

// The interview decision: correspondence is constitutive of evidence, so a
// claim whose quote is not in any recorded acquisition is testimony. It is
// stored and reviewable, and it cannot close a question. Mutation: drop the
// CheckProof branch and this proof succeeds.
func TestTestimonyCannotProve(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))
	if out, isErr := call(t, ts["kb_open_question"], `{"text":"What does the entry return?"}`); isErr {
		t.Fatalf("open question: %s", out)
	}
	if out, isErr := call(t, ts["kb_record_claim"], `{"claim":"the entry returns 7","confidence":"observed","source":"decompiler","source_ref":"t.bin","address":"0x401000","evidence":"return 7;"}`); isErr {
		t.Fatalf("testimony must still be recordable: %q", out)
	}
	f, _ := db.Claim("ws", 1)
	if f.EvidenceVerified || f.EvidenceKind != "" {
		t.Fatalf("an unmatched quote must not be stamped as evidence: %+v", f)
	}
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"7"}`)
	if !isErr || !strings.Contains(out, "testimony") || !strings.Contains(out, "no verified evidence selection") {
		t.Fatalf("testimony must be refused by name, got isErr=%v %q", isErr, out)
	}
	if g, _ := db.Question("ws", 1); g.Status != "open" {
		t.Fatalf("question closed on testimony: %+v", g)
	}
}

// Proof evaluates the selection against the record; it never trusts the stored
// label. Mutation: read f.EvidenceVerified in CheckProof and this stale flag
// closes the question.
func TestProofReEvaluatesRatherThanTrustingTheStoredFlag(t *testing.T) {
	db := openDB(t)
	stale := store.Claim{ProjectID: "ws", ThreadID: "th", Claim: "the entry returns 0",
		Confidence: "observed", Source: "decompiler", Address: "0x401000", Evidence: "return 0;",
		Qualifier:        store.Qualifier{SourceRef: "t.bin"},
		EvidenceVerified: true, EvidenceKind: "recorded", ReceiptID: 99}
	if err := db.AddClaim(&stale); err != nil {
		t.Fatal(err)
	}
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))
	call(t, ts["kb_open_question"], `{"text":"What does the entry return?"}`)
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"0"}`)
	if !isErr || !strings.Contains(out, "no verified evidence selection") {
		t.Fatalf("a stale verified flag must not close a question: %q", out)
	}
	if f, _ := db.Claim("ws", 1); f.EvidenceVerified || f.EvidenceKind != "" {
		t.Fatalf("evaluation must clear the stale label: %+v", f)
	}
}

// The re-verify pass exists for runs 1–3 claims recorded before evidence
// verification existed: their quotes were never machine-checked, and the
// run-4 reviewer refused a proof that cited them. Reverify stamps them.
func TestReverifyStampsHistoricalClaims(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, nil))
	_ = ts
	// Recorded tool output, as the engine stores it.
	ev := store.Event{ThreadID: "th", Kind: "tool_result", Payload: []byte(`{"id":"t1","is_error":false,"text":"uVar5 = IoCreateDevice(lVar1,0,local_48,0x22,0,'\\0',&DAT_140004270);","chars":74}`)}
	if err := db.AddEvent(&ev); err != nil {
		t.Fatal(err)
	}
	// Facts as an old run recorded them: a matching quote with whitespace
	// drift, a fabricated quote, and an inferred claim that is not eligible.
	for _, f := range []store.Claim{
		{ProjectID: "ws", ThreadID: "th", Claim: "a", Confidence: "observed", Source: "decompiler", Address: "0x1", Evidence: "IoCreateDevice(lVar1,0,local_48,0x22,0,'\\0',&DAT_140004270);"},
		{ProjectID: "ws", ThreadID: "th", Claim: "b", Confidence: "observed", Source: "decompiler", Address: "0x2", Evidence: "KeBugCheckEx(0xdead);"},
		{ProjectID: "ws", ThreadID: "th", Claim: "c", Confidence: "inferred", Source: "reasoning"},
	} {
		if err := db.AddClaim(&f); err != nil {
			t.Fatal(err)
		}
	}

	checked, fixed, err := Reverify(reveng.Pack, db, "ws")
	if err != nil || checked != 2 || fixed != 1 {
		t.Fatalf("want checked=2 fixed=1, got checked=%d fixed=%d err=%v", checked, fixed, err)
	}
	f1, _ := db.Claim("ws", 1)
	f2, _ := db.Claim("ws", 2)
	if !f1.EvidenceVerified || f2.EvidenceVerified {
		t.Fatalf("reverify stamped the wrong claims: %+v %+v", f1, f2)
	}
	// A second pass is a no-op: the verified claim is skipped.
	if _, fixed, err := Reverify(reveng.Pack, db, "ws"); err != nil || fixed != 0 {
		t.Fatalf("second pass should fix nothing, fixed=%d err=%v", fixed, err)
	}
}

// Run 3: question 1 had been closed under the old rules (one claim, no answer) and
// the lead's complete proof was refused with "already proven".
func TestProvenQuestionCanTakeAStrongerProof(t *testing.T) {
	db := openDB(t)
	agree := true
	review := func(context.Context, store.Question, string, []store.Claim, []store.Coverage) (bool, string, error) {
		if agree {
			return true, "", nil
		}
		return false, "nothing shows the functions were named", nil
	}
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}, true, nil, review))
	recordOutput(t, db, "th", "FUN_2();", "rename_symbols_batch: succeeded 1")
	call(t, ts["kb_open_question"], `{"text":"What does entry call? Name them."}`)
	call(t, ts["kb_record_claim"], `{"claim":"entry calls FUN_2","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x1","evidence":"FUN_2();"}`)
	call(t, ts["kb_record_claim"], `{"claim":"FUN_2 renamed DriverEntry","confidence":"observed","source":"ghidra_edit","source_ref":"target.bin","address":"0x2","evidence":"rename_symbols_batch: succeeded 1"}`)
	// The old-style closure: one claim, no answer.
	if err := db.ProveQuestion("ws", 1, []int64{1}, "", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if out, _ := call(t, ts["kb_list"], `{}`); !strings.Contains(out, "UNREVIEWED") {
		t.Fatalf("an answerless proof must be flagged in kb_list: %s", out)
	}
	// A refused re-proof leaves the old proof in place.
	agree = false
	if out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"entry calls FUN_2"}`); !isErr || !strings.Contains(out, "named") {
		t.Fatalf("weak re-proof should be refused by review: %q", out)
	}
	if g, _ := db.Question("ws", 1); len(g.ProofClaims) != 1 || g.Answer != "" {
		t.Fatalf("refused re-proof changed the question: %+v", g)
	}
	agree = true
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1,2],"answer":"entry calls FUN_2, renamed DriverEntry"}`)
	if isErr || !strings.Contains(out, "replaces") {
		t.Fatalf("stronger proof should replace the old one: %q", out)
	}
	if g, _ := db.Question("ws", 1); len(g.ProofClaims) != 2 || g.Answer == "" {
		t.Fatalf("question not updated: %+v", g)
	}
}

// The receipt check: an observed claim's evidence is looked up, whitespace-
// normalized, in the thread's recorded tool output. A paraphrase is stored as
// testimony (downgraded, not refused); an exact quote is evidence. Breaks
// loudly if the lookup is dropped from kb_record_claim.
func TestEvidenceVerifiedAgainstRecordedToolOutput(t *testing.T) {
	db := openDB(t)
	sc := Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}
	ts := byName(Tools(reveng.Pack, db, sc, true, nil, nil))

	// What a Ghidra tool returned, as the engine records it.
	ev := store.Event{ThreadID: "th", Kind: "tool_result", Payload: []byte(`{"id":"t1","is_error":false,"text":"` +
		"FUN_14000231c(param_1)\\n\\n  uVar5 = IoCreateDevice(lVar1,0,local_48,0x22,0,'\\\\0',&DAT_140004270);\\n  return uVar5;" + `","chars":137}`)}
	if err := db.AddEvent(&ev); err != nil {
		t.Fatal(err)
	}

	// Same words, different line breaks: whitespace drift must still match.
	out, isErr := call(t, ts["kb_record_claim"], `{"claim":"FUN_14000231c creates the device","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x14000231c","evidence":"uVar5 = IoCreateDevice(lVar1,0,local_48,0x22,0,'\\0',&DAT_140004270);  return uVar5;"}`)
	if isErr || !strings.Contains(out, "verified against an identified acquisition") {
		t.Fatalf("exact quote should verify: %q", out)
	}
	if f, _ := db.Claim("ws", 1); !f.EvidenceVerified || f.EvidenceKind != "recorded" {
		t.Fatalf("claim 1 stored without the verified flag: %+v", f)
	}

	// Fabricated evidence is stored as testimony.
	out, isErr = call(t, ts["kb_record_claim"], `{"claim":"FUN_14000231c calls KeBugCheckEx","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x14000231c","evidence":"KeBugCheckEx(0xdead);"}`)
	if isErr || !strings.Contains(out, "testimony") {
		t.Fatalf("a fabricated quote must be downgraded in the reply: %q", out)
	}
	if f, _ := db.Claim("ws", 2); f.EvidenceVerified || f.EvidenceKind != "" {
		t.Fatalf("claim 2 must not be verified: %+v", f)
	}

	listOut, _ := call(t, ts["kb_list"], `{}`)
	if strings.Count(listOut, "TESTIMONY") != 1 {
		t.Fatalf("kb_list must flag exactly the testimony:\n%s", listOut)
	}
	if !strings.Contains(listOut, "1 [observed/decompiler] @0x14000231c ") || strings.Contains(listOut, "1 [observed/decompiler] @0x14000231c TESTIMONY") {
		t.Fatalf("the verified claim must not carry the flag:\n%s", listOut)
	}
}

// Receipt identity: the event a quote was found in is the acquisition. Two
// claims quoting one recorded tool result share a receipt; a quote from a
// different result carries a different one. Breaks loudly if receipt capture
// is dropped — every id becomes 0 and the two results merge.
func TestReceiptIdentity(t *testing.T) {
	db := openDB(t)
	sc := Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}
	ts := byName(Tools(reveng.Pack, db, sc, true, nil, nil))

	ev1 := store.Event{ThreadID: "th", Kind: "tool_result", Payload: []byte(`{"text":"call FUN_14000231c\n  uVar5 = IoCreateDevice(lVar1,0,local_48,0x22,0,'\\0',&DAT_140004270);\n  return uVar5;"}`)}
	ev2 := store.Event{ThreadID: "th", Kind: "tool_result", Payload: []byte(`{"text":"FUN_14000231c calls KeBugCheckEx(0xdead) on the error path."}`)}
	for _, ev := range []*store.Event{&ev1, &ev2} {
		if err := db.AddEvent(ev); err != nil {
			t.Fatal(err)
		}
	}

	// Claims 1 and 2 both quote the first result; claim 3 quotes the second.
	for _, args := range []string{
		`{"claim":"FUN_14000231c creates the device","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x14000231c","evidence":"uVar5 = IoCreateDevice(lVar1,0,local_48,0x22,0,'\\0',&DAT_140004270);"}`,
		`{"claim":"FUN_14000231c returns the device status","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x14000231c","evidence":"return uVar5;"}`,
		`{"claim":"FUN_14000231c bugchecks on the error path","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x14000231c","evidence":"calls KeBugCheckEx(0xdead)"}`,
	} {
		if out, isErr := call(t, ts["kb_record_claim"], args); isErr || !strings.Contains(out, "verified") {
			t.Fatalf("claim should verify: %q", out)
		}
	}

	f1, _ := db.Claim("ws", 1)
	f2, _ := db.Claim("ws", 2)
	f3, _ := db.Claim("ws", 3)
	if f1.ReceiptID != ev1.ID || f2.ReceiptID != ev1.ID {
		t.Fatalf("quotes from one result must share its receipt: %d %d, want %d", f1.ReceiptID, f2.ReceiptID, ev1.ID)
	}
	if f3.ReceiptID != ev2.ID {
		t.Fatalf("a quote from a different result must carry its own receipt: %d, want %d", f3.ReceiptID, ev2.ID)
	}
	if f1.ReceiptID == f3.ReceiptID {
		t.Fatalf("two results collapsed into one receipt: %d", f1.ReceiptID)
	}

	// A claim verified before receipt identity shipped is backfilled.
	legacy := store.Claim{ProjectID: "ws", ThreadID: "th", Agent: "lead", Claim: "legacy",
		Confidence: "observed", Source: "decompiler", Address: "0x14000231c",
		Evidence: "IoCreateDevice(lVar1,0,local_48,0x22,0,'\\0',&DAT_140004270);", EvidenceVerified: true}
	if err := db.AddClaim(&legacy); err != nil {
		t.Fatal(err)
	}
	if checked, fixed, err := Reverify(reveng.Pack, db, "ws"); err != nil || checked != 1 || fixed != 1 {
		t.Fatalf("backfill: want checked=1 fixed=1, got %d/%d err=%v", checked, fixed, err)
	}
	if f, _ := db.Claim("ws", legacy.ID); f.ReceiptID != ev1.ID {
		t.Fatalf("legacy claim's receipt not backfilled: %+v", f)
	}
}

// The coverage ledger: negatives need a note, and kb_list shows the ledger
// so a surface with no entry reads as unexamined, not clean.
func TestCoverageTool(t *testing.T) {
	db := openDB(t)
	ts := byName(Tools(reveng.Pack, db, Scope{ProjectID: "ws", ThreadID: "th", Agent: "worker-1"}, false, nil, nil))

	for _, args := range []string{
		`{"surface":"","outcome":"examined"}`,          // no surface
		`{"surface":"0x1","outcome":"looked_fine"}`,    // unknown outcome
		`{"surface":"0x1","outcome":"no_issue_found"}`, // negative without a note
		`{"surface":"0x1","outcome":"ruled_out"}`,      // negative without a note
	} {
		if out, isErr := call(t, ts["kb_record_coverage"], args); !isErr {
			t.Fatalf("should reject %s, got %q", args, out)
		}
	}
	for _, args := range []string{
		`{"surface":"0x140012a40","outcome":"examined","note":"pseudocode read; claims 3-5"}`,
		`{"surface":"0x140014000","outcome":"no_issue_found","note":"no auth check on the ioctl path; dispatch table at 0x140014000 has no validation before the handler"}`,
		`{"surface":"0x140016000","outcome":"needs_follow_up","note":"caller unresolved"}`,
	} {
		if out, isErr := call(t, ts["kb_record_coverage"], args); isErr {
			t.Fatalf("valid coverage rejected: %s", out)
		}
	}
	out, _ := call(t, ts["kb_list"], `{}`)
	for _, want := range []string{"[examined] 0x140012a40", "[no_issue_found] 0x140014000", "[needs_follow_up] 0x140016000", "1 needs_follow_up entries open"} {
		if !strings.Contains(out, want) {
			t.Fatalf("kb_list must show %q in the ledger:\n%s", want, out)
		}
	}
}

// The repro rule: every step's observed quote is checked against recorded
// tool output in code, and one unmatched quote refuses the whole proof —
// dropping the block is the downgrade, not keeping unverified steps.
func TestReproStepsVerifiedInCode(t *testing.T) {
	db := openDB(t)
	sc := Scope{ProjectID: "ws", ThreadID: "th", Agent: "lead"}
	agree := func(context.Context, store.Question, string, []store.Claim, []store.Coverage) (bool, string, error) {
		return true, "", nil
	}
	ts := byName(Tools(reveng.Pack, db, sc, true, nil, agree))

	if err := db.AddEvent(&store.Event{ThreadID: "th", Kind: "tool_result", Payload: []byte(`{"id":"t1","is_error":false,"text":"$ whoami.exe /diag\nDiagnosticMode: ENABLED (flag at 0x140005730)\nexit 0","chars":72}`)}); err != nil {
		t.Fatal(err)
	}
	call(t, ts["kb_open_question"], `{"text":"How does whoami.exe enable diagnostic mode?"}`)
	call(t, ts["kb_record_claim"], `{"claim":"the /diag switch sets the flag at 0x140005730","confidence":"observed","source":"decompiler","source_ref":"target.bin","address":"0x140005730","evidence":"DiagnosticMode: ENABLED (flag at 0x140005730)"}`)

	// Step 2 quotes output that was never recorded: refused, precisely.
	out, isErr := call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"run whoami.exe /diag","repro":[
		{"action":"run whoami.exe /diag","observed":"DiagnosticMode: ENABLED (flag at 0x140005730)"},
		{"action":"confirm","observed":"flag was set to TRUE, confirmed by debugger"}
	]}`)
	if !isErr || !strings.Contains(out, "repro step 2") || !strings.Contains(out, "not found in this thread's recorded tool output") {
		t.Fatalf("unverified repro step must refuse with its step number: %q", out)
	}
	if g, _ := db.Question("ws", 1); g.Status != "open" {
		t.Fatalf("question closed on an unverified repro step: %+v", g)
	} else if g.RefusalTrace == nil || g.RefusalTrace.Stage != "recorded_steps" ||
		len(g.RefusalTrace.Issues) != 1 || !strings.Contains(g.RefusalTrace.Issues[0].Message, "step 2") {
		t.Fatalf("recorded step refusal trace: %+v", g.RefusalTrace)
	}

	// The reviewer must have seen the repro steps on the passing proof.
	seenRepro := false
	hook := func(ctx context.Context, g store.Question, answer string, claims []store.Claim, cov []store.Coverage) (bool, string, error) {
		seenRepro = len(g.Repro) == 2 && g.Repro[0].Verified && g.Repro[1].Verified
		return agree(ctx, g, answer, claims, cov)
	}
	ts = byName(Tools(reveng.Pack, db, sc, true, nil, hook))
	out, isErr = call(t, ts["kb_prove_question"], `{"question_id":1,"claim_ids":[1],"answer":"run whoami.exe /diag","repro":[
		{"action":"run whoami.exe /diag","observed":"DiagnosticMode: ENABLED (flag at 0x140005730)"},
		{"action":"read the exit status","observed":"exit 0"}
	]}`)
	if isErr || !strings.Contains(out, "2 machine-verified repro steps") {
		t.Fatalf("verified repro should close the question: %q", out)
	}
	if !seenRepro {
		t.Fatal("the reviewer never saw the verified repro steps")
	}
	g, _ := db.Question("ws", 1)
	if g.Status != "proven" || len(g.Repro) != 2 || !g.Repro[1].Verified {
		t.Fatalf("repro not stored on the question: %+v", g.Repro)
	}
	if out, _ := call(t, ts["kb_list"], `{}`); !strings.Contains(out, "repro: 2 verified steps") {
		t.Fatalf("kb_list must show the repro proof:\n%s", out)
	}
}
