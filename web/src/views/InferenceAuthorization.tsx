// Inference authorization for one project: what may receive its data now,
// who decided, and the deliberate flow to change it. The server evaluates
// and records everything; this view never decides anything itself.
import { useCallback, useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import type { Project } from "../api";
import {
  inferenceApi, LOCATION_INFO, OUTCOME_LABEL, PRESET_INFO,
  type Dispatch, type InferenceView, type Policy, type Preset, type ProviderSnap, type Warning,
} from "../inference";
import { fmtWhen } from "../incident";
import { errorText, Loading, ReasonDialog, Refused, Section } from "./incident/shared";
import "./incident/incident.css";
import "./inference.css";

const RETENTIONS = [
  { id: "zero", label: "Zero retention" },
  { id: "contractual", label: "Contractual arrangement" },
  { id: "limited", label: "Limited retention" },
  { id: "standard", label: "Standard provider retention" },
];

export function InferencePill({ label, tone }: { label: string; tone: string }) {
  return <Badge className={`inf-pill inf-${tone}`}>{label}</Badge>;
}

const presetLabel = (p: Preset | undefined) => (p ? PRESET_INFO[p as Exclude<Preset, "">]?.label ?? p : "Unrestricted (legacy)");

export function InferenceAuthorization({ ws, onChanged }: { ws: Project; onChanged: () => void }) {
  const [view, setView] = useState<InferenceView | null>(null);
  const [activity, setActivity] = useState<Dispatch[]>([]);
  const [err, setErr] = useState("");
  const [editing, setEditing] = useState(false);
  const [revoking, setRevoking] = useState(false);

  const load = useCallback(async () => {
    try {
      const [v, a] = await Promise.all([inferenceApi.view(ws.id), inferenceApi.activity(ws.id, 30)]);
      setView(v);
      setActivity(a);
      setErr("");
    } catch (e) {
      setErr(errorText(e));
    }
  }, [ws.id]);
  useEffect(() => { setView(null); setEditing(false); void load(); }, [load]);

  if (!view) return err ? <Refused text={err} onRetry={load} /> : <Loading what="inference authorization" />;
  const st = view.status;
  const changed = async () => { setEditing(false); await load(); onChanged(); };
  const widened = st.grant && st.grant.policy.preset !== "local_only";

  return (
    <div className="inf-view">
      <Section title="In force now" hint="Computed by the server from this project's requested policy, its latest recorded authorization and any deployment ceiling. Every model request is checked against it immediately before it is sent."
        actions={<>
          {!editing && <Button size="sm" onClick={() => setEditing(true)}>Change authorization</Button>}
          {widened && <Button size="sm" variant="outline" onClick={() => setRevoking(true)}>Revoke: local only</Button>}
        </>}>
        <div className="inf-now">
          <InferencePill label={st.label} tone={st.tone} />
          {st.disclosure && <p className="inf-disclosure">{st.disclosure}</p>}
        </div>
        <dl className="inc-glance">
          <div><dt>Policy in force</dt><dd>{presetLabel(st.effective.preset)}</dd></div>
          {st.effective.pending && <div><dt>Requested</dt><dd>{presetLabel(st.requested.preset)}: <strong>waiting for an authorization</strong>. Until one is recorded, the policy in force applies.</dd></div>}
          <div><dt>Authorization</dt><dd>{st.grant ? <>{st.grant.decision_id} · revision {st.grant.revision} · {fmtWhen(st.grant.at)}</> : "None recorded: local-device models only"}</dd></div>
          {st.effective.providers.length > 0 && <div><dt>Authorized providers</dt><dd>{st.effective.providers.join(", ")}</dd></div>}
          {st.effective.categories.length > 0 && <div><dt>Permitted off this host</dt><dd>{st.effective.categories.map(c => view.categories.find(x => x.id === c)?.label ?? c).join(", ")}</dd></div>}
          {st.effective.allowed_retention && <div><dt>Retention required</dt><dd>{st.effective.allowed_retention.join(" or ") || "none admitted"}</dd></div>}
          {st.ceiling && <div><dt>Deployment ceiling</dt><dd>{presetLabel(st.ceiling)}</dd></div>}
        </dl>
        <table className="inc-table inf-roles">
          <thead><tr><th>Role</th><th>Profile</th><th>Runs</th><th>Now</th></tr></thead>
          <tbody>{st.roles.map(r => (
            <tr key={r.role}>
              <td>{r.role}</td><td>{r.profile || "—"}</td><td>{LOCATION_INFO[r.location]}</td>
              <td>{r.allowed ? <Badge className="plain">may run</Badge> : <><Badge className="err">blocked</Badge> <span className="small">{r.reason}</span></>}</td>
            </tr>
          ))}</tbody>
        </table>
      </Section>

      {editing && <ChangeAuthorization ws={ws} view={view} onCancel={() => setEditing(false)} onDone={changed} />}

      <Section title="Model profiles as declared" hint="Where each model runs and how its provider keeps data are your declarations. THESEUS verifies none of them; only a local device's loopback address is checked. Edit them under Model profiles.">
        <div className="inc-table-wrap">
          <table className="inc-table">
            <thead><tr><th>Profile</th><th>Endpoint</th><th>Runs</th><th>Retention</th><th>Processing</th><th>Approval</th></tr></thead>
            <tbody>{view.providers.map(({ provider: p, location_label, retention_label, region_label }) => (
              <tr key={p.profile}>
                <td className="nowrap"><strong>{p.profile}</strong><div className="small muted">{p.model}</div></td>
                <td className="mono small">{p.endpoint}</td>
                <td>{location_label}</td>
                <td>{retention_label}</td>
                <td>{region_label}</td>
                <td className="small">{p.declarations.approval_ref || "—"}{p.declarations.review_by && <div className="muted">review by {p.declarations.review_by}</div>}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </Section>

      <Section title="Decision history" hint="Append-only. Every authorization, restriction, revocation and refused attempt, with who made it and what they acknowledged. Revocation cannot recall information already sent.">
        {view.decisions.length === 0 ? <p className="muted">No decisions recorded. The project has never authorized anything beyond local-device models.</p> : (
          <ol className="inf-decisions">{view.decisions.map(d => (
            <li key={d.id}>
              <div className="row">
                <Badge className={d.kind === "rejected" ? "err" : "plain"}>{d.kind}</Badge>
                <strong>{presetLabel(d.policy.preset)}</strong>
                <span className="muted small">revision {d.prev_revision} → {d.revision} · {fmtWhen(d.at)} · {d.id}</span>
              </div>
              <div className="small">
                {d.actor.kind.replace(/_/g, " ")} via {d.actor.origin}
                {d.acknowledged && <> · acknowledged warning {d.warning_version}</>}
                {(d.policy.providers?.length ?? 0) > 0 && <> · providers {d.policy.providers!.join(", ")}</>}
              </div>
              {d.reason && <div className="small err">{d.reason}</div>}
              {d.justification && <div className="small muted">“{d.justification}”</div>}
            </li>
          ))}</ol>
        )}
      </Section>

      <Section title="Recent model requests" hint="Metadata of every attempt to reach a model for this project: no request content. A request that was sent is not proof the provider handled it as declared.">
        {activity.length === 0 ? <p className="muted">No model requests recorded yet.</p> : (
          <div className="inc-table-wrap">
            <table className="inc-table">
              <thead><tr><th>When</th><th>Role</th><th>Profile</th><th>Destination</th><th>Outcome</th><th>Revision</th></tr></thead>
              <tbody>{activity.map(a => (
                <tr key={a.id}>
                  <td className="nowrap">{fmtWhen(a.created_at)}</td>
                  <td>{a.agent || a.role}</td>
                  <td>{a.profile}</td>
                  <td className="mono small">{a.destination}</td>
                  <td>{a.outcome === "denied" ? <Badge className="err">{OUTCOME_LABEL[a.outcome]}</Badge> : OUTCOME_LABEL[a.outcome]}{a.detail && <div className="small muted">{a.detail}</div>}</td>
                  <td className="num">{a.revision}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </Section>

      <ReasonDialog open={revoking} title="Return this project to local only?"
        description="Takes effect on the next model request, including runs in progress. It does not recall anything already sent."
        confirm="Revoke" destructive onClose={() => setRevoking(false)}
        onSubmit={async (reason) => { await inferenceApi.revoke(ws.id, reason); await changed(); }} />
    </div>
  );
}

function ChangeAuthorization({ ws, view, onCancel, onDone }: { ws: Project; view: InferenceView; onCancel: () => void; onDone: () => Promise<void> }) {
  const current = view.status.grant?.policy ?? { preset: "local_only" as Preset };
  const [preset, setPreset] = useState<Preset>(current.preset || "local_only");
  const [providers, setProviders] = useState<string[]>(current.providers ?? []);
  // Categories start from what is already authorized, never pre-filled
  // beyond it: widening is always a deliberate tick.
  const [cats, setCats] = useState<string[]>(current.categories ?? []);
  const [retention, setRetention] = useState<string[]>(current.require_retention ?? []);
  const [justification, setJustification] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [review, setReview] = useState<{ warning: Warning | null; providers: ProviderSnap[] } | null>(null);

  const policy: Policy = preset === "local_only"
    ? { preset }
    : { preset, providers, categories: cats, require_retention: retention.length ? retention : undefined };

  const eligible = useMemo(() => view.providers.map(({ provider: p }) => {
    let why = "";
    if (p.location === "") why = "Declare where it runs first (Model profiles).";
    else if (p.location === "local") why = "A local-device model needs no authorization.";
    else if (p.location === "external" && preset !== "approved_external") why = "External providers need the approved external providers policy.";
    else if (retention.length && !retention.includes(p.declarations.retention ?? "")) why = "Its declared retention does not meet the requirement below.";
    return { p, why };
  }), [view.providers, preset, retention]);

  const toggle = (list: string[], set: (v: string[]) => void, id: string, on: boolean) =>
    set(on ? [...new Set([...list, id])] : list.filter(x => x !== id));

  async function startReview() {
    setErr("");
    setBusy(true);
    try {
      setReview(await inferenceApi.preview(ws.id, policy));
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function apply(w: Warning | null) {
    setErr("");
    setBusy(true);
    try {
      await inferenceApi.authorize(ws.id, { policy, justification, ...(w ? { warning_version: w.version, acknowledgment: w.acknowledgment } : {}) });
      setReview(null);
      await onDone();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section title="Change authorization" hint="Choose a policy, the providers and the data they may receive. Anything that permits more than today shows a warning you must acknowledge; anything narrower applies at once." actions={<Button size="sm" variant="outline" onClick={onCancel}>Cancel</Button>}>
      <fieldset className="inf-form" disabled={busy}>
        <legend className="inf-legend">Policy</legend>
        <div className="inf-presets" role="radiogroup">
          {(Object.keys(PRESET_INFO) as Exclude<Preset, "">[]).map(p => (
            <label key={p} className={`inf-preset${preset === p ? " on" : ""}`}>
              <input type="radio" name="preset" checked={preset === p} onChange={() => setPreset(p)} />
              <span><strong>{PRESET_INFO[p].label}</strong><span className="small muted">{PRESET_INFO[p].job}</span></span>
            </label>
          ))}
        </div>

        {preset !== "local_only" && <>
          <legend className="inf-legend">Providers</legend>
          <div className="inf-checks">
            {eligible.map(({ p, why }) => (
              <label key={p.profile} className={`check${why ? " inf-off" : ""}`}>
                <Checkbox disabled={!!why} checked={!why && providers.includes(p.profile)} onCheckedChange={on => toggle(providers, setProviders, p.profile, !!on)} />
                <span><strong>{p.profile}</strong> <span className="mono small">{p.endpoint}</span>
                  <span className="small muted"> · {LOCATION_INFO[p.location]}</span>
                  {why && <span className="small"> — {why}</span>}</span>
              </label>
            ))}
          </div>

          <legend className="inf-legend">Data that may leave this host</legend>
          <p className="small muted">THESEUS does not inspect request contents. A role is refused unless every category it may carry is permitted: the lead, workers and chat may carry all of them; the reviewer and planner carry knowledge-base content and quotes, not raw tool output. Nothing is redacted.</p>
          <div className="row">
            <Button size="sm" variant="outline" onClick={() => setCats(view.categories.map(c => c.id))}>Select all</Button>
            <Button size="sm" variant="outline" onClick={() => setCats([])}>Clear</Button>
          </div>
          <div className="inf-checks inf-cats">
            {view.categories.map(c => (
              <label key={c.id} className="check">
                <Checkbox checked={cats.includes(c.id)} onCheckedChange={on => toggle(cats, setCats, c.id, !!on)} />
                <span><strong>{c.label}</strong><span className="small muted"> {c.description}</span></span>
              </label>
            ))}
          </div>

          <legend className="inf-legend">Retention requirement (optional)</legend>
          <p className="small muted">Admit only providers whose declared retention is one of these. A provider with no declaration never qualifies.</p>
          <div className="inf-checks inf-inline">
            {RETENTIONS.map(r => (
              <label key={r.id} className="check">
                <Checkbox checked={retention.includes(r.id)} onCheckedChange={on => toggle(retention, setRetention, r.id, !!on)} />{r.label}
              </label>
            ))}
          </div>
        </>}

        <label className="field"><span>Justification (recorded with the decision)</span>
          <Textarea rows={2} value={justification} onChange={e => setJustification(e.target.value)} placeholder="e.g. client agreement C-42 permits the reviewer on our Azure tenant" />
        </label>
        <Refused text={err} />
        <div className="row"><Button onClick={startReview}>Review this change</Button></div>
      </fieldset>

      <AuthorizationReview open={!!review} review={review} policy={policy} view={view} busy={busy} err={err}
        onCancel={() => { setReview(null); setErr(""); }} onApply={apply} />
    </Section>
  );
}

// The warning, with the specific providers, endpoints and categories beside
// it. The acknowledgment box starts unticked; closing the dialog authorizes
// nothing.
function AuthorizationReview({ open, review, policy, view, busy, err, onCancel, onApply }: {
  open: boolean; review: { warning: Warning | null; providers: ProviderSnap[] } | null; policy: Policy; view: InferenceView;
  busy: boolean; err: string; onCancel: () => void; onApply: (w: Warning | null) => void;
}) {
  const [ack, setAck] = useState(false);
  useEffect(() => { if (open) setAck(false); }, [open]);
  if (!review) return null;
  const w = review.warning;
  const label = (id: string) => view.categories.find(c => c.id === id)?.label ?? id;
  return (
    <Dialog open={open} onOpenChange={o => { if (!o && !busy) onCancel(); }}>
      <DialogContent showCloseButton={false} className="inf-dialog">
        <DialogHeader>
          <DialogTitle>{w ? w.title : "Apply this restriction?"}</DialogTitle>
          <DialogDescription>{w ? `Warning ${w.version}` : "This change permits nothing new. It applies to the next model request, including runs in progress."}</DialogDescription>
        </DialogHeader>
        {w && <div className="inf-warning">{w.body.map((p, i) => <p key={i}>{p}</p>)}</div>}
        <dl className="inc-glance">
          <div><dt>Policy</dt><dd>{presetLabel(policy.preset)}</dd></div>
          {review.providers.map(p => (
            <div key={p.profile}><dt>{p.profile}</dt><dd><div className="mono small">{p.endpoint}</div><div className="small muted">{p.model} · {LOCATION_INFO[p.location]}</div></dd></div>
          ))}
          {(policy.categories?.length ?? 0) > 0 && <div><dt>Data categories</dt><dd>{policy.categories!.map(label).join(", ")}</dd></div>}
          {(policy.require_retention?.length ?? 0) > 0 && <div><dt>Retention required</dt><dd>{policy.require_retention!.join(" or ")}</dd></div>}
        </dl>
        {w && (
          <label className="check inf-ack">
            <Checkbox checked={ack} onCheckedChange={v => setAck(!!v)} />
            <span>{w.acknowledgment}</span>
          </label>
        )}
        <Refused text={err} />
        <DialogFooter>
          <DialogClose render={<Button variant="outline" disabled={busy} />}>Cancel</DialogClose>
          <Button variant={w ? "destructive" : "default"} disabled={busy || (!!w && !ack)} onClick={() => onApply(w)}>
            {busy ? "Recording…" : w ? w.action : "Apply restriction"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
