// Inference authorization: types mirroring internal/inference and the API
// calls of internal/api/inference.go. The server decides everything; the UI
// only shows the decision and collects an explicit acknowledgment.
import { req, type Declarations } from "./api";

export type Preset = "" | "local_only" | "approved_infrastructure" | "approved_external";
export type Location = "" | "local" | "self_hosted" | "external";

export interface Policy {
  preset: Preset;
  providers?: string[];
  categories?: string[];
  require_retention?: string[];
}

export interface ProviderSnap {
  profile: string;
  model: string;
  endpoint: string;
  location: Location;
  declarations: Declarations;
}

export interface Grant {
  decision_id: string;
  revision: number;
  policy: Policy;
  providers: ProviderSnap[];
  at: number;
}

export interface Effective {
  preset: Preset;
  providers: string[];
  categories: string[];
  allowed_retention?: string[];
  revision: number;
  pending: boolean;
}

export interface RoleVerdict {
  role: string;
  profile: string;
  location: Location;
  allowed: boolean;
  reason?: string;
  categories: string[];
}

export interface InferenceStatus {
  requested: Policy;
  grant: Grant | null;
  effective: Effective;
  label: string;
  tone: "neutral" | "network" | "external" | "blocked" | "pending";
  disclosure?: string;
  roles: RoleVerdict[];
  ceiling?: Preset;
}

export interface Decision {
  seq: number;
  id: string;
  project_id: string;
  at: number;
  actor: { id: string; kind: string; origin: string };
  kind: "authorize" | "restrict" | "revoke" | "rejected";
  prev_revision: number;
  revision: number;
  prev_policy: Policy;
  policy: Policy;
  providers: ProviderSnap[] | null;
  warning_kind?: string;
  warning_version?: string;
  acknowledged: boolean;
  justification?: string;
  reason?: string;
}

export interface Warning {
  kind: "external" | "network";
  version: string;
  title: string;
  body: string[];
  acknowledgment: string;
  action: string;
}

export interface CategoryInfo { id: string; label: string; description: string }

export interface ProviderRow {
  provider: ProviderSnap;
  location_label: string;
  retention_label: string;
  region_label: string;
}

export interface InferenceView {
  status: InferenceStatus;
  decisions: Decision[];
  providers: ProviderRow[];
  categories: CategoryInfo[];
  presets: Preset[];
  warnings: Warning[];
}

export interface Dispatch {
  id: number;
  thread_id: string;
  agent: string;
  role: string;
  profile: string;
  model: string;
  location: string;
  destination: string;
  categories: string[];
  preset: string;
  revision: number;
  outcome: "transmitted" | "provider_failure" | "denied";
  detail: string;
  created_at: number;
}

const base = (id: string) => `/api/projects/${encodeURIComponent(id)}/inference`;

const norm = (v: InferenceView): InferenceView => ({
  ...v,
  decisions: v.decisions ?? [],
  providers: v.providers ?? [],
  categories: v.categories ?? [],
  warnings: v.warnings ?? [],
  status: { ...v.status, roles: v.status.roles ?? [] },
});

export const inferenceApi = {
  view: async (id: string) => norm(await req<InferenceView>("GET", base(id))),
  preview: (id: string, policy: Policy) =>
    req<{ providers: ProviderSnap[]; warning: Warning | null }>("POST", `${base(id)}/preview`, { policy }),
  authorize: (id: string, body: { policy: Policy; acknowledgment?: string; warning_version?: string; justification?: string }) =>
    req<{ decision: Decision }>("POST", `${base(id)}/authorize`, body),
  revoke: (id: string, justification: string) =>
    req<{ decision: Decision }>("POST", `${base(id)}/revoke`, { justification }),
  activity: async (id: string, limit = 50) =>
    (await req<{ dispatches: Dispatch[] | null }>("GET", `${base(id)}/activity?limit=${limit}`)).dispatches ?? [],
};

export const PRESET_INFO: Record<Exclude<Preset, "">, { label: string; job: string }> = {
  local_only: { label: "Local only", job: "Models declared to run on this THESEUS host, at a loopback address. Nothing leaves this device." },
  approved_infrastructure: { label: "Approved infrastructure", job: "Also models on infrastructure you control, off this host, that you authorize by name." },
  approved_external: { label: "Approved external providers", job: "Also third-party model providers you authorize by name, for the data categories you permit." },
};

export const LOCATION_INFO: Record<Location, string> = {
  "": "Unknown (not declared) — refused by every policy",
  local: "Local device — this THESEUS host",
  self_hosted: "Self-hosted — infrastructure you control, off this host",
  external: "External provider — a third party's service",
};

export const OUTCOME_LABEL: Record<Dispatch["outcome"], string> = {
  transmitted: "Sent",
  provider_failure: "Sent, provider failed",
  denied: "Blocked, not sent",
};
