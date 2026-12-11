import { InferenceLabel, Project } from "../../api";
import { IncidentState, Mode, actionLabel, conditionLabel, outcomeInfo } from "../../incident";

export type Page = "incident" | "evidence" | "watch" | "recovery" | "handoff" | "journal";

export interface AttentionItem {
  key: string;
  stage: Mode;
  tone: "bad" | "warn" | "info";
  title: string;
  detail?: string;
  evidence?: string[];
  go?: { label: string; page: Page | "settings" | "thread"; anchor?: string };
  evaluate?: number; // a remediation id the item can evaluate in place
  scope?: true; // the fix is a scope change
}

// Escalations a responder has looked at, remembered in this browser only.
// The server has no acknowledgement: an escalation stays in the record.
const readKey = (projectId: string) => `incident-read-escalation:${projectId}`;
export function lastReadEscalation(projectId: string): number {
  try { return Number(localStorage.getItem(readKey(projectId)) ?? 0) || 0; } catch { return 0; }
}
export function markEscalationsRead(projectId: string, id: number) {
  try { localStorage.setItem(readKey(projectId), String(id)); } catch { /* storage unavailable */ }
}

// attention is computed, never asked of a model: every item is a query over
// the incident state, worded as what was or was not observed. Whether a run
// will be refused comes from the server's own inference evaluation (the one
// every request is checked against), never from a mirror of it here.
export function attention(s: IncidentState, project: Project, inference: InferenceLabel | undefined, readEscalation: number, now = Date.now()): AttentionItem[] {
  const out: AttentionItem[] = [];
  const scope = s.incident.scope;
  const granted = new Set(scope.sources.map(x => x.toLowerCase()));

  if (inference?.blocked?.length) out.push({
    key: "inference", stage: "investigate", tone: "bad",
    title: "Investigation runs will be refused",
    detail: `Inference blocked by policy. ${inference.blocked.map(b => b.endsWith(".") ? b : b + ".").join(" ")}`,
    go: { label: "Review inference authorization", page: "settings" },
  });
  else if (inference?.pending) out.push({
    key: "inference-pending", stage: "investigate", tone: "warn",
    title: "Authorization required",
    detail: "A wider inference policy was requested for this project but has not been authorized. Runs use the policy in force until it is.",
    go: { label: "Review inference authorization", page: "settings" },
  });
  void project;

  if (s.sources.length === 0) out.push({
    key: "no-evidence", stage: "investigate", tone: "warn",
    title: "No telemetry imported yet",
    detail: "Import an export (EVTX JSON, Sysmon, Zeek, journald, auditd, osquery, CSV, JSONL) or start a collector. Nothing can be investigated before then.",
    go: { label: "Add evidence", page: "evidence", anchor: "add-evidence" },
  });
  const ungranted = s.sources.filter(src => !granted.has(src.name.toLowerCase()));
  if (ungranted.length) out.push({
    key: "ungranted", stage: "investigate", tone: "warn",
    title: `${ungranted.length} ${ungranted.length === 1 ? "source is" : "sources are"} held but not granted`,
    detail: `${ungranted.map(x => x.name).join(", ")}: agents and watches cannot read these until you grant them to the incident.`,
    go: { label: "Review sources", page: "evidence", anchor: "sources" }, scope: true,
  });
  for (const h of scope.hosts) {
    if (!s.host_counts[h.toLowerCase()]) out.push({
      key: `host-${h}`, stage: "investigate", tone: "warn",
      title: `${h} is in scope but has no records`,
      detail: "No telemetry from this host is held. That is missing visibility, not evidence that nothing happened there.",
      go: { label: "Add evidence", page: "evidence", anchor: "add-evidence" },
    });
  }
  for (const src of s.sources) {
    if (src.rejected.length) out.push({
      key: `rejected-${src.id}`, stage: "investigate", tone: "info",
      title: `${src.name}: ${src.rejected.length} ${src.rejected.length === 1 ? "item" : "items"} could not be read`,
      detail: `Kept as rejections with their reason, e.g. ${src.rejected[0].ref}: ${src.rejected[0].reason}`,
      go: { label: "See rejections", page: "evidence", anchor: "sources" },
    });
  }

  const fresh = s.escalations.filter(e => e.id > readEscalation).sort((a, b) => b.id - a.id);
  for (const e of fresh.slice(0, 5)) {
    const w = s.watches.find(x => x.id === e.watch_id);
    out.push({
      key: `esc-${e.id}`, stage: "watch", tone: e.condition === "critical_source_unavailable" || e.condition === "contradicts_recorded_conclusion" ? "bad" : "warn",
      title: `${conditionLabel(e.condition)}${e.hosts.length ? ` on ${e.hosts.join(", ")}` : ""}`,
      detail: `${w ? `Watch “${w.name}”` : `Watch #${e.watch_id}`} · ${e.detail}`,
      evidence: e.evidence, go: { label: "Open in Watch", page: "watch", anchor: "escalations" },
    });
  }
  if (fresh.length > 5) out.push({ key: "esc-more", stage: "watch", tone: "warn", title: `${fresh.length - 5} more new escalations`, go: { label: "Open in Watch", page: "watch", anchor: "escalations" } });

  // A watch that skipped records for scope says so only in the journal. Since
  // the last scope change, those records were seen by nobody: surface them.
  const lastScope = Math.max(0, ...s.journal.filter(e => e.kind === "scope").map(e => e.id));
  const skipped = new Map<string, number>();
  for (const e of s.journal) {
    if (e.kind === "watch_scope" && e.id > lastScope) {
      const n = Number(e.to) || Number(/(\d+) new record/.exec(e.reason)?.[1]) || 1;
      skipped.set(e.actor, (skipped.get(e.actor) ?? 0) + n);
    }
  }
  if (skipped.size) {
    const total = [...skipped.values()].reduce((a, b) => a + b, 0);
    out.push({
      key: "watch-scope", stage: "watch", tone: "warn",
      title: `${total} new ${total === 1 ? "record was" : "records were"} outside the scope and not evaluated by any watch`,
      detail: "They came from a source that is not granted, a host not in scope, or a time outside the window. If they matter, widen the scope; watches only read records inside it.",
      go: { label: "See them in the journal", page: "journal" }, scope: true,
    });
  }

  for (const c of s.collectors) {
    if (c.status === "active" && !c.healthy) out.push({
      key: `col-${c.id}`, stage: "watch", tone: "bad",
      title: `Collector ${c.source} is not healthy`, detail: c.health,
      go: { label: "Open collectors", page: "watch", anchor: "collectors" },
    });
  }
  const active = s.watches.filter(w => w.status === "active");
  for (const w of active) {
    if (w.last_error) out.push({ key: `werr-${w.id}`, stage: "watch", tone: "bad", title: `Watch “${w.name}” failed its last run`, detail: w.last_error, go: { label: "Open watches", page: "watch", anchor: "watches" } });
    if (w.outage.length) out.push({ key: `wout-${w.id}`, stage: "watch", tone: "bad", title: `Watch “${w.name}”: critical source unavailable`, detail: `${w.outage.join(", ")}: silence from a source is not absence of activity.`, go: { label: "Open watches", page: "watch", anchor: "watches" } });
    if (w.auto_wake && w.max_wakes > 0 && w.wakes_used >= w.max_wakes) out.push({ key: `wbud-${w.id}`, stage: "watch", tone: "info", title: `Watch “${w.name}” has used its wake budget`, detail: `${w.wakes_used} of ${w.max_wakes} model wakes used; escalations are still recorded, but no model is woken.`, go: { label: "Open watches", page: "watch", anchor: "watches" } });
    if (w.expires_at && w.expires_at > now && w.expires_at - now < 6 * 3600_000) out.push({ key: `wexp-${w.id}`, stage: "watch", tone: "info", title: `Watch “${w.name}” expires soon`, detail: new Date(w.expires_at).toLocaleString(), go: { label: "Open watches", page: "watch", anchor: "watches" } });
  }
  if (s.incident.mode === "watch" && active.length === 0) out.push({
    key: "watch-none", stage: "watch", tone: "warn",
    title: "The incident is in Watch, but no watch is active",
    detail: "Nothing is checking new telemetry. Define a watch from the indicators you established.",
    go: { label: "New watch", page: "watch", anchor: "new-watch" },
  });

  if (s.incident.mode === "handoff" && !s.notes.some(n => n.kind === "recommendation")) out.push({
    key: "handoff-recs", stage: "handoff", tone: "info",
    title: "No recommendations recorded for the handoff",
    detail: "The report will carry findings and gaps, but no suggested next actions.",
    go: { label: "Add a recommendation", page: "handoff", anchor: "notes" },
  });

  for (const r of s.remediations) {
    const what = `${actionLabel(r.action)} on ${r.targets.join(", ")}`;
    if (!r.latest_verification) {
      out.push({ key: `rem-${r.id}`, stage: "verify", tone: "warn", title: `Not yet evaluated: ${what}`, detail: `Reported by ${r.performed_by}. Nothing has compared telemetry before and after it.`, evaluate: r.id, go: { label: "Open in Recovery", page: "recovery", anchor: `rem-${r.id}` } });
      continue;
    }
    const o = outcomeInfo(r.latest_verification.outcome);
    if (o.tone !== "ok") out.push({
      key: `remo-${r.id}`, stage: "verify", tone: o.tone === "bad" ? "bad" : o.tone === "warn" ? "warn" : "info",
      title: `${o.label}: ${what}`, detail: r.latest_verification.detail.reasons?.[0],
      evidence: r.latest_verification.detail.criteria?.flatMap(c => c.after).slice(0, 8),
      evaluate: r.id, go: { label: "Open in Recovery", page: "recovery", anchor: `rem-${r.id}` },
    });
  }
  return out;
}
