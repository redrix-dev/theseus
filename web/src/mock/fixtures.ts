import type { api, Assertion, Breakdown, Call, Catalog, Claim, DeckEvent, Pack, Procedure, Project, State, Thread } from "../api";

const time = Date.UTC(2026, 11, 7, 16, 30);
export const sampleProjectId = "sample-atlas";
const sampleThreadId = "atlas-header";
const run = "atlas-run";
const objective = "Document the Atlas file header";
const prompt = "Read the sample file header and document how the parser identifies the format.";
const reply = "The reader recognizes Atlas files by the four-byte signature `ATLS`. The meaning of the flags field is still open.";
const quote = 'memcmp(header, "ATLS", 4)';
const repro = [{ action: "Read the sample header parser", observed: quote, verified: true }];

const pack: Pack = {
  id: "reveng", name: "Reverse engineering", disclosure_label: "Finding",
  assertion_statuses: ["candidate", "reported", "accepted", "rejected", "duplicate"],
  assessment: { levels: ["informational", "low", "medium", "high", "critical"], minimum_verified: 0 },
  artifacts: [{ id: "binary", label: "Binary" }],
  sources: [
    { id: "decompiler", label: "Decompiler", proof_capable: true, requires_artifact: false, requires_address: true, direct_allowed: true },
    { id: "reasoning", label: "Reasoning", proof_capable: false, requires_artifact: false, requires_address: false, direct_allowed: false },
  ],
  outcomes: [
    { id: "examined", label: "Examined", note_required: false },
    { id: "no_issue_found", label: "No issue found", note_required: true },
    { id: "needs_follow_up", label: "Needs follow-up", note_required: false },
  ],
};

const defaults = {
  lead_prompt: "Document the file format and cite recorded output.",
  worker_prompt: "Inspect the assigned function and record observations.",
  dynamic_prompt: "Answer questions about the sample project.",
};

export const toolCatalog: Catalog = {
  tools: [
    { name: "mcp__ghidra__get_pseudocode", source: "ghidra", description: "Read decompiled output for a function", read_only: true, schema_chars: 430 },
    { name: "kb_record_claim", source: "kb", description: "Record a claim with its evidence", read_only: false, schema_chars: 780 },
    { name: "kb_open_question", source: "kb", description: "Open a question for the objective", read_only: false, schema_chars: 230, lead_only: true },
  ],
  errors: {},
};

export function makeProject(id: string, name: string, project_dir: string, profile: string): Project {
  const tools = toolCatalog.tools.map(tool => tool.name);
  return {
    id, name, project_dir, pack: pack.id,
    mcp: [{ name: "ghidra", url: "http://127.0.0.1:8080/mcp", enabled: true }],
    lead: { profile, prompt: defaults.lead_prompt, tools, max_turns: 60 },
    worker: { profile, prompt: defaults.worker_prompt, tools: tools.slice(0, 2), max_turns: 12 },
    dynamic_role: { profile, prompt: defaults.dynamic_prompt, tools: [], max_turns: 30 },
    max_workers: 3, folder_write: false, budget_usd: 1, repeat_fail_limit: 3, planner_mode: true, review_proofs: true,
  };
}

export function seedState(empty: boolean): State {
  const profile = "Sample model";
  const project = makeProject(sampleProjectId, "Atlas archive reader", "C:/Samples/atlas", profile);
  project.goal = "Document how the sample reader interprets the Atlas archive format.";
  project.condition = "Atlas sample reader 1.2";
  return structuredClone({
    pack, packs: [pack.id], defaults, running: [],
    profiles: empty ? [] : [{
      name: profile, format: "openai", base_url: "https://models.example.invalid/v1",
      connection_id: "sample-provider", model: "atlas-example", context_window: 32768, max_tokens: 4096,
    }],
    connections: empty ? [] : [{
      id: "sample-provider", name: "Sample provider", base_url: "https://models.example.invalid/v1", has_key: true,
    }],
    projects: empty ? [] : [project, makeProject("sample-empty", "Empty project", "C:/Samples/empty", profile)],
  } satisfies State);
}

export const sampleThreads: Thread[] = [
  { id: sampleThreadId, project_id: sampleProjectId, title: "Map the Atlas header", kind: "static", created_at: time, updated_at: time + 18000 },
  { id: "atlas-notes", project_id: sampleProjectId, title: "Notes for the next pass", kind: "dynamic", created_at: time - 86400000, updated_at: time - 86400000 },
];

export const emptyKnowledge: Awaited<ReturnType<typeof api.kb>> = {
  objectives: [], questions: [], claims: [], coverage: [], artifacts: [],
};

const claim: Claim = {
  id: 1, thread_id: sampleThreadId, agent: "worker-1", claim: "The first four bytes identify an Atlas file.",
  confidence: "observed", source: "decompiler", address: "0x401280", evidence: quote,
  evidence_verified: true, evidence_kind: "recorded", receipt_id: 7,
  qualifier: { source_ref: "atlas-reader", environment: "Sample reader 1.2" },
  derived_from: [], created_at: time + 7100,
};

export const sampleKnowledge: typeof emptyKnowledge = {
  ...emptyKnowledge,
  objectives: [{ id: 1, thread_id: sampleThreadId, run_id: run, title: objective, created_at: time + 1000 }],
  questions: [
    {
      id: 1, thread_id: sampleThreadId, objective_id: 1, text: "How does the reader recognize an Atlas file?",
      status: "proven", condition: "Sample reader 1.2", proof_claim_id: 1, proof_claims: [1],
      proof_evidence: [{ claim_id: 1, kind: "recorded", receipt_id: 7 }],
      answer: "The parser compares the first four bytes against `ATLS`.", repro, created_at: time + 2000,
      corroboration: { source: 1, mechanism: 1, acquisition: 1 },
    },
    {
      id: 2, thread_id: sampleThreadId, objective_id: 1, text: "Which flags affect how entries are read?",
      status: "open", proof_claims: [], answer: "", repro: [], created_at: time + 10000,
      last_refusal: "The cited quote does not appear in the recorded output.",
      refusal_trace: {
        stage: "evidence", claim_ids: [2], recorded_at: time + 11000,
        issues: [{ claim_id: 2, message: "The cited quote does not appear in the recorded output." }],
      },
    },
  ],
  claims: [claim, {
    ...claim, id: 2, claim: "The flags field may select an alternate layout.",
    evidence: "layout_mode = flags & 1", evidence_verified: false, evidence_kind: "", receipt_id: undefined,
    created_at: time + 9000,
  }],
  coverage: [
    { id: 1, thread_id: sampleThreadId, objective_id: 1, agent: "worker-1", surface: "Header signature", outcome: "examined", note: "Compared the signature bytes in the parser.", created_at: time + 8000 },
    { id: 2, thread_id: sampleThreadId, objective_id: 1, agent: "lead", surface: "Flags field", outcome: "needs_follow_up", note: "Follow reads of the flags field in the entry reader.", created_at: time + 10000 },
  ],
};

function event(id: number, agent: string, kind: string, payload: DeckEvent["payload"]): DeckEvent {
  return { id, thread_id: sampleThreadId, run_id: run, agent, kind, payload, created_at: time + id * 1000 };
}

const toolName = toolCatalog.tools[0].name;
const toolCall = { id: "read-header", name: toolName, input: { function: "0x401280" } };
export const sampleEvents = [
  event(1, "lead", "user", { text: prompt }),
  event(2, "lead", "run_start", {}),
  event(3, "lead", "objective", { title: objective }),
  event(4, "worker-1", "worker_start", { intent: "Read the sample header parser", profile: "Sample model" }),
  event(5, "worker-1", "call", { id: 1 }),
  event(6, "worker-1", "tool_use", toolCall),
  event(7, "worker-1", "tool_result", { id: toolCall.id, text: `if (${quote} != 0) return BAD_FORMAT;` }),
  event(8, "worker-1", "claim", claim),
  event(9, "worker-1", "coverage", sampleKnowledge.coverage[0]),
  event(10, "worker-1", "worker_end", { reason: "completed", turns: 2, claims: [1] }),
  event(11, "lead", "question", sampleKnowledge.questions[0]),
  event(12, "reviewer", "review", { answers: false, question_id: 2, missing: "No recorded quote supports the flags interpretation." }),
  event(13, "lead", "text", { text: reply }),
  event(14, "lead", "run_end", { reason: "completed", turns: 4 }),
];

const call: Call = {
  id: 1, thread_id: sampleThreadId, run_id: run, agent: "worker-1", profile: "Sample model", model: "atlas-example",
  request: { model: "atlas-example", messages: [{ role: "user", content: prompt }], tools: [{ function: { name: toolName } }] },
  response: { message: { content: [{ type: "tool_use", ...toolCall }] } },
  input_tokens: 2184, output_tokens: 128, cache_read_tokens: 1024, cost_usd: 0.0038, duration_ms: 1231,
  recovered_calls: 0, error: "", created_at: time + 5000,
};
export const sampleCalls = [call, {
  ...call, id: 2, agent: "reviewer", output_tokens: 0, cache_read_tokens: 0, cost_usd: 0, duration_ms: 315,
  response: { error: "Sample endpoint timed out" }, error: "Sample endpoint timed out", created_at: time + 11500,
}];
export const breakdown: Breakdown = {
  sections: [
    { label: "System prompt", group: "system", chars: 3460, tokens: 865 },
    { label: toolName, group: "tools", chars: 430, tokens: 108 },
    { label: "Messages", group: "messages", chars: 4844, tokens: 1211 },
  ],
  totals: { system: 865, tools: 108, messages: 1211 },
};

export const sampleFinding: Assertion = {
  id: 1, objective_id: 1, title: "Atlas header signature", assessment: "informational", status: "candidate",
  summary: "The sample reader compares the first four bytes against the expected format signature.",
  claim_ids: [1], repro, created_at: time + 16000, updated_at: time + 16000,
};

export function makePlan(assertion: Assertion, id: number): Procedure {
  return {
    id, assertion_id: assertion.id, title: "Verify the documented signature", scope: "Sample Atlas reader",
    hypotheses: [],
    steps: [{ description: "Print the expected sample signature.", script: 'Write-Output "ATLS"', tool: "PowerShell", expected: "ATLS", promotes: "" }],
    no_go: "Use the sample file only.", status: "draft", refuse_reason: "",
  };
}
