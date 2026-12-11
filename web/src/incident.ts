// SecDef incident API. Types mirror the Go JSON (internal/store evidence.go and
// lifecycle.go, internal/telemetry, internal/api incident.go and lifecycle.go).
import { req } from "./api";

export type Mode = "investigate" | "watch" | "handoff" | "verify";

export interface Scope {
  hosts: string[];
  identities: string[];
  time_from?: string;
  time_to?: string;
  sources: string[];
}

export interface Incident {
  project_id: string;
  mode: Mode;
  scope: Scope;
  created_at: number;
  updated_at: number;
}

export interface JournalEntry {
  id: number;
  actor: string;
  kind: string;
  from: string;
  to: string;
  evidence: string[];
  reason: string;
  created_at: number;
}

export interface EvSource {
  id: number;
  name: string;
  format: string;
  acquisition: string;
  file_name: string;
  file_sha256: string;
  file_size: number;
  records: number;
  duplicates: number;
  rejected: { ref: string; reason: string }[];
  time_min: number;
  time_max: number;
  untimed: number;
  notes: string;
  created_at: number;
}

export interface EvRecord {
  source_id: number;
  source: string;
  evidence_id: string;
  seq: number;
  raw_ref: string;
  raw: string;
  sha256: string;
  provider?: string;
  event_code?: string;
  original_id?: string;
  event_time?: string;
  time_ms?: number;
  time_confidence: string;
  host?: string;
  user?: string;
  pid?: string;
  ppid?: string;
  image?: string;
  command_line?: string;
  parent_image?: string;
  parent_command_line?: string;
  file_path?: string;
  file_hash?: string;
  src_ip?: string;
  src_port?: string;
  dst_ip?: string;
  dst_port?: string;
  dst_host?: string;
  registry_key?: string;
  category?: string;
  ingested_at: number;
}

export interface Descriptor {
  id: string;
  name: string;
  kind: string;
  categories: string[];
  collection: string;
  retention: string;
  constraints: string;
  validated: string;
}

export interface Collector {
  id: number;
  source: string;
  format: string;
  path: string;
  offset: number;
  lines: number;
  status: "active" | "paused" | "cancelled";
  last_poll_at: number;
  last_success_at: number;
  last_new_at: number;
  last_error: string;
  created_at: number;
  healthy: boolean;
  health: string;
  adapter: Descriptor;
}

export interface Indicator {
  name: string;
  host?: string;
  user?: string;
  category?: string;
  event_code?: string;
  image_like?: string;
  command_like?: string;
  file_like?: string;
  registry_like?: string;
  dst_ip?: string;
  dst_port?: string;
}

export interface Watch {
  id: number;
  name: string;
  indicators: Indicator[];
  critical_sources: string[];
  max_silence_sec: number;
  interval_sec: number;
  expires_at: number;
  max_wakes: number;
  wakes_used: number;
  auto_wake: boolean;
  thread_id: string;
  status: "active" | "paused" | "cancelled" | "expired";
  cursor: number;
  outage: string[];
  scanned: number;
  last_run_at: number;
  last_success_at: number;
  last_error: string;
  created_at: number;
}

export interface WatchHit {
  id: number;
  watch_id: number;
  indicator: string;
  evidence_id: string;
  host: string;
  time_ms: number;
  created_at: number;
}

export interface Escalation {
  id: number;
  watch_id: number;
  condition: string;
  evidence: string[];
  hosts: string[];
  detail: string;
  wake_status: string;
  thread_id: string;
  created_at: number;
}

export interface Criterion {
  indicator: Indicator;
  expect: "absent" | "present";
}

export interface CriterionResult {
  indicator: string;
  expect: string;
  before_count: number;
  after_count: number;
  elsewhere_after_count: number;
  before: string[];
  after: string[];
  elsewhere_after: string[];
  met: boolean;
}

export interface TargetCoverage {
  host: string;
  through_ms: number;
  after_count: number;
  untimed: number;
  covered: boolean;
  window_covered: boolean;
}

export interface VerificationDetail {
  outcome: string;
  statement: string;
  performed_at: number;
  window_end: number;
  sources: string[];
  criteria: CriterionResult[];
  coverage: TargetCoverage[];
  reasons: string[];
  truncated?: boolean;
}

export interface Verification {
  id: number;
  remediation_id: number;
  outcome: string;
  detail: VerificationDetail;
  evaluated_by: string;
  evaluated_at: number;
}

export interface Remediation {
  id: number;
  action: string;
  targets: string[];
  identities: string[];
  performed_at: number;
  performed_by: string;
  note: string;
  criteria: Criterion[];
  window_sec: number;
  registered_by: string;
  registered_at: number;
  latest_verification: Verification | null;
  history: Verification[];
}

export interface Note {
  id: number;
  kind: "annotation" | "recommendation";
  category?: string;
  priority?: number;
  disruptive?: boolean;
  text: string;
  author: string;
  created_at: number;
}

export interface IncidentState {
  incident: Incident;
  journal: JournalEntry[];
  sources: EvSource[];
  formats: Descriptor[];
  scenarios: string[];
  implemented_modes: Mode[];
  line_formats: string[];
  inbox_configured: boolean;
  conditions: string[];
  remediation_actions: string[];
  verification_outcomes: string[];
  verify_statement: string;
  host_counts: Record<string, Record<string, number>>;
  collectors: Collector[];
  watches: Watch[];
  escalations: Escalation[];
  remediations: Remediation[];
  notes: Note[];
}

export interface ImportResult {
  source: EvSource;
  duplicates: string[];
  granted: boolean;
}

export interface EvidencePage {
  records: EvRecord[];
  more: boolean;
  offset: number;
  limit: number;
}

export type EvidenceFilter = Partial<Record<"source" | "host" | "user" | "category" | "event_code" | "image" | "command" | "file" | "registry" | "dst_ip" | "dst_port" | "from" | "to" | "order" | "desc", string>> & { offset?: number; limit?: number };

const base = (id: string) => `/api/projects/${encodeURIComponent(id)}`;

// Go encodes a nil slice as null; every list the views map over is normalized.
function normalize(s: IncidentState): IncidentState {
  const list = <T,>(xs: T[] | null | undefined) => xs ?? [];
  return {
    ...s,
    incident: { ...s.incident, scope: { ...s.incident.scope, hosts: list(s.incident.scope.hosts), identities: list(s.incident.scope.identities), sources: list(s.incident.scope.sources) } },
    journal: list(s.journal), sources: list(s.sources).map(src => ({ ...src, rejected: list(src.rejected) })),
    formats: list(s.formats), scenarios: list(s.scenarios), implemented_modes: list(s.implemented_modes), line_formats: list(s.line_formats),
    conditions: list(s.conditions), remediation_actions: list(s.remediation_actions), verification_outcomes: list(s.verification_outcomes),
    host_counts: s.host_counts ?? {}, collectors: list(s.collectors), escalations: list(s.escalations),
    watches: list(s.watches).map(w => ({ ...w, indicators: list(w.indicators), critical_sources: list(w.critical_sources), outage: list(w.outage) })),
    remediations: list(s.remediations).map(r => ({ ...r, targets: list(r.targets), identities: list(r.identities), criteria: list(r.criteria), history: list(r.history) })),
    notes: list(s.notes),
  };
}

export const incidentApi = {
  state: (id: string) => req<IncidentState>("GET", `${base(id)}/incident`).then(normalize),
  setScope: (id: string, scope: Scope, reason: string) => req<Incident>("PUT", `${base(id)}/incident/scope`, { scope, reason }),
  setMode: (id: string, mode: Mode, reason: string) => req<Incident>("PUT", `${base(id)}/incident/mode`, { mode, reason }),
  report: (id: string) => req<string>("GET", `${base(id)}/incident/report?format=md`),
  reportURL: (id: string, format: "md" | "json") => `${base(id)}/incident/report?format=${format}`,
  importFile: async (id: string, file: File, o: { name: string; format: string; notes: string; grant: boolean }) => {
    const q = new URLSearchParams({ name: o.name, format: o.format, file_name: file.name, notes: o.notes, grant: o.grant ? "1" : "0" });
    const r = await fetch(`${base(id)}/evidence?${q}`, { method: "POST", body: file });
    const text = await r.text();
    const data = text ? JSON.parse(text) : null;
    if (!r.ok) throw new Error(data?.error ?? `${r.status} ${r.statusText}`);
    return data as ImportResult;
  },
  importDemo: (id: string, scenario: string) => req<ImportResult>("POST", `${base(id)}/evidence/demo`, { scenario }),
  evidence: (id: string, f: EvidenceFilter) => {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(f)) if (v !== undefined && v !== "") q.set(k, String(v));
    return req<EvidencePage>("GET", `${base(id)}/evidence?${q}`).then(p => ({ ...p, records: p.records ?? [] }));
  },
  record: (id: string, eid: string) => req<{ record: EvRecord; intact: boolean }>("GET", `${base(id)}/evidence/${encodeURIComponent(eid)}`),
  createCollector: (id: string, c: { source: string; format: string; path: string; notes: string; grant: boolean; reason: string }) =>
    req<Collector>("POST", `${base(id)}/incident/collectors`, c),
  setCollector: (id: string, cid: number, status: string, reason: string) => req<Collector>("PUT", `${base(id)}/incident/collectors/${cid}`, { status, reason }),
  createWatch: (id: string, w: { name: string; indicators: Indicator[]; critical_sources: string[]; max_silence_sec: number; interval_sec: number; expires_at: string; max_wakes: number; auto_wake: boolean; from_start: boolean; reason: string }) =>
    req<Watch>("POST", `${base(id)}/incident/watches`, w),
  setWatch: (id: string, wid: number, status: string, reason: string) => req<Watch>("PUT", `${base(id)}/incident/watches/${wid}`, { status, reason }),
  runWatch: (id: string, wid: number) => req<{ watch: Watch; escalations: Escalation[] }>("POST", `${base(id)}/incident/watches/${wid}/run`),
  hits: (id: string, wid: number) => req<WatchHit[]>("GET", `${base(id)}/incident/watches/${wid}/hits`).then(h => h ?? []),
  tick: (id: string) => req<unknown>("POST", `${base(id)}/incident/tick`),
  registerRemediation: (id: string, r: { action: string; targets: string[]; identities: string[]; performed_at: string; performed_by: string; note: string; criteria: Criterion[]; window_sec: number }) =>
    req<Remediation>("POST", `${base(id)}/incident/remediations`, r),
  evaluate: (id: string, rid: number) => req<{ detail: VerificationDetail; recorded: boolean }>("POST", `${base(id)}/incident/remediations/${rid}/evaluate`),
  addNote: (id: string, n: { kind: string; category?: string; priority?: number; disruptive?: boolean; text: string }) =>
    req<Note>("POST", `${base(id)}/incident/notes`, n),
};

// ---- words -----------------------------------------------------------------

export const MODES: { id: Mode; label: string; job: string }[] = [
  { id: "investigate", label: "Investigate", job: "Work out what happened from the granted telemetry." },
  { id: "watch", label: "Watch", job: "Code checks new records against your watches; a model is only woken within its budget." },
  { id: "handoff", label: "Hand off", job: "Assemble the report responders act on, every statement tied to its records." },
  { id: "verify", label: "Verify", job: "Compare telemetry before and after each reported remediation." },
];

const CONDITIONS: Record<string, string> = {
  indicator_observed: "Indicator observed",
  activity_resumed: "Activity resumed",
  unaffected_asset_observed: "Seen on a host not yet established as affected",
  related_to_established_evidence: "Related to established evidence",
  contradicts_recorded_conclusion: "Contradicts a recorded conclusion",
  scope_expanded: "Scope widened",
  critical_source_unavailable: "Critical source unavailable",
};
export const conditionLabel = (c: string) => CONDITIONS[c] ?? c.replaceAll("_", " ");

// Outcome words are the store's; none of them says "secure". The label keeps
// that distance: it says what the telemetry showed, never what is true.
const OUTCOMES: Record<string, { label: string; tone: "ok" | "warn" | "bad" | "plain" }> = {
  verified_remediation_criteria: { label: "Criteria met in held telemetry", tone: "ok" },
  observed_improvement: { label: "Improvement observed", tone: "ok" },
  partial_remediation: { label: "Partially met", tone: "warn" },
  continued_suspicious_activity: { label: "Activity continued", tone: "bad" },
  contradictory_observations: { label: "Contradictory observations", tone: "warn" },
  insufficient_evidence: { label: "Not enough telemetry to say", tone: "plain" },
};
export const outcomeInfo = (o: string) => OUTCOMES[o] ?? { label: o.replaceAll("_", " "), tone: "plain" as const };

export const actionLabel = (a: string) => ({
  host_isolated: "Host isolated", credentials_reset: "Credentials reset", sessions_revoked: "Sessions revoked",
  software_patched: "Software patched", files_removed: "Files removed", persistence_removed: "Persistence removed",
  services_restored: "Services restored", other: "Other",
} as Record<string, string>)[a] ?? a;

export const INDICATOR_FIELDS: { key: keyof Indicator; label: string; hint: string }[] = [
  { key: "host", label: "Host", hint: "exact, e.g. WS01" },
  { key: "image_like", label: "Process image contains", hint: "e.g. upd.exe" },
  { key: "command_like", label: "Command line contains", hint: "e.g. -enc" },
  { key: "dst_ip", label: "Destination IP", hint: "exact" },
  { key: "dst_port", label: "Destination port", hint: "exact" },
  { key: "user", label: "User", hint: "exact" },
  { key: "file_like", label: "File path contains", hint: "" },
  { key: "registry_like", label: "Registry key contains", hint: "" },
  { key: "category", label: "Category", hint: "e.g. process, network" },
  { key: "event_code", label: "Event code", hint: "e.g. 4688" },
];

export function fmtWhen(ms?: number): string {
  if (!ms) return "—";
  const d = new Date(ms);
  return d.toLocaleString([], { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function fmtAgo(ms?: number, now = Date.now()): string {
  if (!ms) return "never";
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

export const isEvidenceId = (s: string) => /^ev:[a-z0-9][a-z0-9_-]{0,39}:\d+$/i.test(s);
