// Types mirror the Go JSON (internal/config, internal/store, internal/engine).

export interface Profile {
  name: string;
  format: "openai" | "anthropic" | "openai-responses";
  base_url: string;
  connection_id?: string;
  api_key?: string;
  has_key?: boolean;
  clear_key?: boolean;
  original_name?: string;
  model: string;
  temperature?: number | null;
  max_tokens?: number;
  max_tokens_field?: string;
  context_window?: number;
  reasoning_effort?: string;
  thinking?: string;
  max_retries?: number;
  non_streaming?: boolean;
  recover_text_calls?: boolean | null;
  input_price?: number;
  cache_read_price?: number;
  output_price?: number;
  headers?: Record<string, string>;
  session_header?: string;
  // The operator's declaration of where the model executes. "" is unknown,
  // which every inference policy refuses (see internal/inference).
  locality?: "" | "local" | "self_hosted" | "external";
  // Retention and compliance statements; shown as declarations, never verified.
  declarations?: Declarations;
}

export interface Declarations {
  retention?: "" | "zero" | "limited" | "standard" | "contractual";
  retention_days?: number;
  training_use?: "" | "no" | "yes";
  region?: string;
  approval_ref?: string;
  account?: string;
  notes?: string;
  review_by?: string; // YYYY-MM-DD
}

export interface ProviderConnection {
  id: string;
  name: string;
  base_url: string;
  api_key?: string;
  has_key?: boolean;
  clear_key?: boolean;
  from_profile?: string;
}

export interface MCPServer {
  name: string;
  url: string;
  headers?: Record<string, string>;
  enabled: boolean;
}

export interface Role {
  profile: string;
  prompt: string;
  tools: string[];
  max_turns: number;
  max_duration_sec?: number;
  max_tool_output_chars?: number;
}

export interface Project {
  id: string;
  name: string;
  project_dir: string;
  goal?: string;
  condition?: string;
  pack?: string;
  mcp: MCPServer[];
  lead: Role;
  worker: Role;
  dynamic_role: Role;
  max_workers: number;
  folder_write: boolean;
  budget_usd: number;
  repeat_fail_limit: number;
  frame_untrusted?: boolean | null;
  micro_workers?: boolean | null;
  planner_mode?: boolean | null;
  review_proofs?: boolean | null;
  dynamic_scope?: string;
  // The requested inference policy. Changes go through the inference
  // authorization endpoints; a settings save never changes it.
  data_policy?: string;
  inference?: { providers?: string[]; categories?: string[]; require_retention?: string[] };
}

export interface PackProvenance {
  id: string;
  label: string;
  description?: string;
  proof_capable: boolean;
  requires_artifact: boolean;
  requires_address: boolean;
  direct_allowed: boolean;
}

export interface PackOutcome {
  id: string;
  label: string;
  description?: string;
  note_required: boolean;
}

export interface Pack {
  id: string;
  name: string;
  sources: PackProvenance[];
  outcomes: PackOutcome[];
  disclosure_label?: string;
  assertion_statuses?: string[];
  assessment: { levels: string[]; minimum_verified: number };
  artifacts: { id: string; label: string }[];
  lanes?: string[]; // empty = every lane
  read_only?: boolean;
  data_policy?: string;
  telemetry?: boolean; // projects of this pack have an incident
}

export interface InferenceLabel {
  label: string;
  tone: "neutral" | "network" | "external" | "blocked" | "pending";
  disclosure?: string;
  preset?: string;
  pending?: boolean;
  blocked?: string[]; // "role (profile): reason" for every role the policy refuses
}

export interface State {
  profiles: Profile[];
  connections: ProviderConnection[];
  projects: Project[];
  running: string[];
  pack: Pack;
  packs: string[];
  pack_views?: Record<string, Pack>;
  // The effective inference policy per project, computed by the server.
  inference?: Record<string, InferenceLabel>;
  defaults: { lead_prompt: string; worker_prompt: string; dynamic_prompt: string };
}

export interface Thread {
  id: string;
  project_id: string;
  title: string;
  kind: "static" | "dynamic" | "execution";
  plan_id?: number;
  created_at: number;
  updated_at: number;
}

export interface DeckEvent {
  id: number;
  thread_id: string;
  run_id: string;
  agent: string;
  kind: string;
  payload: any;
  created_at: number;
}

export interface Objective {
  id: number;
  thread_id: string;
  run_id: string;
  title: string;
  created_at: number;
}

export interface Question {
  id: number;
  thread_id: string;
  objective_id: number;
  text: string;
  status: "open" | "proven";
  condition?: string;
  last_refusal?: string;
  refusal_trace?: {
    stage: "evidence" | "recorded_steps" | "review";
    claim_ids: number[];
    issues: { message: string; claim_id?: number; conflict_id?: number }[];
    recorded_at: number;
  };
  proof_claim_id?: number;
  proof_claims: number[];
  proof_evidence?: ProofEvidence[];
  answer: string;
  repro: ReproStep[];
  corroboration?: { source: number; mechanism: number; acquisition: number; unresolved?: string[] };
  created_at: number;
}

export interface ProofEvidence {
  claim_id: number;
  kind: "recorded" | "artifact";
  receipt_id?: number;
  artifact_id?: number;
}

export interface ReproStep {
  action: string;
  observed: string;
  verified: boolean;
}

export interface Claim {
  id: number;
  thread_id: string;
  agent: string;
  claim: string;
  confidence: "observed" | "inferred";
  source: string;
  address: string;
  evidence: string;
  evidence_verified: boolean;
  evidence_kind?: "recorded" | "artifact" | "";
  receipt_id?: number;
  qualifier?: { source_ref?: string; environment?: string };
  derived_from: number[];
  supersedes?: number[];
  supersede_reason?: string;
  assumed?: string;
  assumed_reason?: string;
  created_at: number;
}

export interface Artifact {
  id: number;
  project_id: string;
  claim_id: number;
  sha256: string;
  size: number;
  name: string;
  media_type: string;
  origin: string;
  created_at: number;
}

export interface Coverage {
  id: number;
  thread_id: string;
  objective_id: number;
  agent: string;
  surface: string;
  outcome: string;
  note: string;
  created_at: number;
}

export interface Procedure {
  id: number;
  assertion_id: number;
  title: string;
  scope: string;
  hypotheses: { claim: string; class: string; target_class: string; poe_level: number; grounded_in: number[] }[];
  steps: { description: string; script: string; tool: string; expected: string; promotes: string; placeholder?: string; from_step?: number; capture?: string }[];
  no_go: string;
  status: string;
  refuse_reason: string;
}

export interface Assertion {
  id: number;
  objective_id: number;
  title: string;
  assessment: string;
  status: "candidate" | "reported" | "accepted" | "rejected" | "duplicate";
  summary: string;
  claim_ids: number[];
  repro: ReproStep[];
  created_at: number;
  updated_at: number;
}

export interface Call {
  id: number;
  thread_id: string;
  run_id: string;
  agent: string;
  profile: string;
  model: string;
  request?: any;
  response?: any;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cost_usd: number;
  duration_ms: number;
  recovered_calls: number;
  error: string;
  created_at: number;
}

export interface Section {
  label: string;
  group: "system" | "tools" | "messages";
  chars: number;
  tokens: number;
}

export interface Breakdown {
  sections: Section[] | null;
  totals: Record<string, number>;
}

export interface CatalogTool {
  name: string;
  source: string;
  description: string;
  read_only: boolean;
  schema_chars: number;
  lead_only?: boolean;
}

export interface Catalog {
  tools: CatalogTool[];
  errors: Record<string, string>;
}

export interface ProbeResult {
  ok: boolean;
  verdict: "native" | "recovered" | "in_reasoning" | "truncated" | "no_call" | "error";
  detail: string;
  text: string;
  thinking: string;
  thinking_chars: number;
  stop_reason: string;
  max_tokens: number;
  args: string;
  usage: { input_tokens: number; output_tokens: number };
  duration_ms: number;
}

export async function req<T>(method: string, url: string, body?: unknown): Promise<T> {
  const r = await fetch(url, {
    method,
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  const data = text && r.ok && r.headers.get("Content-Type")?.startsWith("text/markdown")
    ? text
    : text ? JSON.parse(text) : null;
  if (!r.ok) throw new Error(data?.error ?? `${r.status} ${r.statusText}`);
  return data as T;
}

export const api = {
  // Lists are normalized here too: Go encodes a nil slice as null.
  state: () =>
    req<State>("GET", "/api/state").then((s) => ({
      ...s,
      profiles: s.profiles ?? [],
      connections: s.connections ?? [],
      running: s.running ?? [],
      projects: (s.projects ?? []).map((w) => ({
        ...w,
        mcp: w.mcp ?? [],
        lead: { ...w.lead, tools: w.lead?.tools ?? [] },
        worker: { ...w.worker, tools: w.worker?.tools ?? [] },
        dynamic_role: { ...(w.dynamic_role ?? { profile: "", prompt: "", max_turns: 30 }), tools: w.dynamic_role?.tools ?? [] },
      })),
    })),
  putProfiles: (ps: Profile[]) => req<State>("PUT", "/api/profiles", ps),
  putModels: (profiles: Profile[], connections: ProviderConnection[]) =>
    req<State>("PUT", "/api/models", { profiles, connections }),
  probe: (p: Profile) => req<ProbeResult>("POST", "/api/profiles/probe", p),
  createProject: (name: string, project_dir: string, pack = "") =>
    req<Project>("POST", "/api/projects", { name, project_dir, pack }),
  putProject: (ws: Project) => req<Project>("PUT", `/api/projects/${ws.id}`, ws),
  deleteProject: (id: string) => req("DELETE", `/api/projects/${id}`),
  tools: (id: string, refresh = false) =>
    req<Catalog>("GET", `/api/projects/${id}/tools${refresh ? "?refresh=1" : ""}`),
  kb: (id: string) =>
    req<{ objectives: Objective[]; questions: Question[]; claims: Claim[]; coverage: Coverage[]; artifacts: Artifact[] }>("GET", `/api/projects/${id}/kb`),
  uploadArtifact: async (id: string, claimID: number, file: File) => {
    const form = new FormData();
    form.append("file", file);
    const r = await fetch(`/api/projects/${id}/claims/${claimID}/artifacts`, { method: "POST", body: form });
    const text = await r.text();
    const data = text ? JSON.parse(text) : null;
    if (!r.ok) throw new Error(data?.error ?? `${r.status} ${r.statusText}`);
    return data as Artifact;
  },
  deleteArtifact: (id: string, artifactID: number) => req<{ deleted: boolean }>("DELETE", `/api/projects/${id}/artifacts/${artifactID}`),
  reverifyKb: (id: string) => req<{ checked: number; fixed: number }>("POST", `/api/projects/${id}/kb/reverify`),
  assertions: (id: string) => req<Assertion[]>("GET", `/api/projects/${id}/assertions`),
  setAssertionStatus: (id: string, fid: number, status: string) =>
    req<Assertion>("PUT", `/api/projects/${id}/assertions/${fid}/status`, { status }),
  assertionReport: (id: string, fid: number) => req<string>("GET", `/api/projects/${id}/assertions/${fid}/report`),
  draftProcedure: (id: string, fid: number) => req<Procedure>("POST", `/api/projects/${id}/assertions/${fid}/plan`),
  procedures: (id: string) => req<Procedure[]>("GET", `/api/projects/${id}/plans`),
  setPlanStatus: (id: string, pid: number, status: string, refuse_reason?: string) =>
    req<Procedure>("PUT", `/api/projects/${id}/plans/${pid}/status`, { status, refuse_reason }),
  executeProcedure: (id: string, pid: number) => req<unknown>("POST", `/api/projects/${id}/plans/${pid}/execute`),
  resumePlan: (id: string, pid: number) => req<unknown>("POST", `/api/projects/${id}/plans/${pid}/resume`),
  abortPlan: (id: string, pid: number) => req<unknown>("POST", `/api/projects/${id}/plans/${pid}/abort`),
  planRuns: (id: string, pid: number) => req<{ step_index: number; description: string; script: string; output: string; exit_code: number; duration_ms: number }[]>("GET", `/api/projects/${id}/plans/${pid}/runs`),
  threads: (id: string) => req<Thread[]>("GET", `/api/projects/${id}/threads`),
  createThread: (id: string, kind: "static" | "dynamic" = "static") =>
    req<Thread>("POST", `/api/projects/${id}/threads`, { kind }),
  execThread: (id: string, fid: number) =>
    req<Thread>("POST", `/api/projects/${id}/assertions/${fid}/thread`),
  deleteThread: (id: string) => req("DELETE", `/api/threads/${id}`),
  events: (id: string) => req<DeckEvent[]>("GET", `/api/threads/${id}/events`),
  send: (id: string, text: string) => req("POST", `/api/threads/${id}/messages`, { text }),
  stop: (id: string) => req("POST", `/api/threads/${id}/stop`),
  calls: (ws: string, thread?: string) =>
    req<Call[]>("GET", `/api/projects/${ws}/calls${thread ? `?thread=${thread}` : ""}`),
  call: (id: number) => req<{ call: Call; breakdown: Breakdown }>("GET", `/api/calls/${id}`),
  listDir: (path?: string) =>
    req<{ path: string; parent: string; dirs: string[]; sep: string }>(
      "GET",
      `/api/fs${path ? `?path=${encodeURIComponent(path)}` : ""}`,
    ),
};

// The pack a project is built from, in that pack's own words. state.pack is the
// default pack only; a SecDef project read with it shows another pack's labels.
export function projectPack(state: State, project?: Project): Pack {
  return (project?.pack && state.pack_views?.[project.pack]) || state.pack;
}

export const fmtTokens =(n: number) => (n >= 1000 ? `${(n / 1000).toFixed(1)}k` : `${n}`);
export const fmtCost = (n: number) => (n === 0 ? "$0" : n < 0.01 ? `$${n.toFixed(4)}` : `$${n.toFixed(3)}`);
export const fmtTime = (ms: number) => new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
