import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { useState } from "react";
import { Project } from "../../api";
import { Criterion, IncidentState, Remediation, Verification, actionLabel, fmtWhen, incidentApi, outcomeInfo } from "../../incident";
import { EvidenceList, Refused, Section, errorText, splitList, toLocalInput, toRFC3339 } from "./shared";
import { IndicatorEditor } from "./Watch";

const toneClass = (t: string) => ({ ok: "proven", warn: "inferred", bad: "err", plain: "open" } as Record<string, string>)[t] ?? "open";

export function IncidentRecovery({ project, state, reload }: { project: Project; state: IncidentState; reload: () => Promise<void> }) {
  const [creating, setCreating] = useState(state.remediations.length === 0);
  return (
    <div className="inc-page">
      <p className="inc-statement">{state.verify_statement}</p>
      <Section title="Reported remediations" id="remediations"
        hint="What responders say they did. THESEUS performs none of these actions; it compares the telemetry it holds before and after each one."
        actions={!creating && <Button size="sm" onClick={() => setCreating(true)}>Register a remediation</Button>}>
        {creating && <NewRemediation project={project} state={state} onDone={async () => { setCreating(false); await reload(); }} onCancel={state.remediations.length ? () => setCreating(false) : undefined} />}
        {state.remediations.length === 0 && !creating && <p className="muted">Nothing registered yet.</p>}
        <ul className="inc-rows">
          {[...state.remediations].reverse().map(r => <RemediationRow key={r.id} project={project} r={r} reload={reload} />)}
        </ul>
      </Section>
    </div>
  );
}

function RemediationRow({ project, r, reload }: { project: Project; r: Remediation; reload: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const v = r.latest_verification;
  async function evaluate() {
    setBusy(true);
    setErr("");
    setNote("");
    try {
      const res = await incidentApi.evaluate(project.id, r.id);
      setNote(res.recorded ? "Evaluated; the new outcome is recorded." : "Evaluated; nothing changed since the last recorded outcome, so nothing new was recorded.");
      await reload();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <li className="inc-row inc-rem" id={`rem-${r.id}`}>
      <div className="inc-row-main">
        <p><b>{actionLabel(r.action)}</b> on {r.targets.join(", ")}
          {v ? <Badge className={toneClass(outcomeInfo(v.outcome).tone)}>{outcomeInfo(v.outcome).label}</Badge> : <Badge className="open">not evaluated</Badge>}</p>
        <p className="small muted">Reported by {r.performed_by} as done {fmtWhen(r.performed_at)} · observed for {windowText(r.window_sec)} after{r.identities.length ? ` · identities ${r.identities.join(", ")}` : ""}</p>
        {r.note && <p className="small">{r.note}</p>}
        <ul className="inc-indicators small">
          {r.criteria.map((c, i) => <li key={i}>Expect <b>{c.indicator.name}</b> to be {c.expect === "absent" ? "absent from the targets" : "present on the targets"}</li>)}
        </ul>
        {v && <VerificationView v={v} />}
        {r.history.length > 1 && (
          <details className="small"><summary>{r.history.length} evaluations recorded</summary>
            <ol className="inc-history">{[...r.history].reverse().map(h => <li key={h.id}>{fmtWhen(h.evaluated_at)}: {outcomeInfo(h.outcome).label} <span className="muted">by {h.evaluated_by}</span></li>)}</ol>
          </details>)}
        <Refused text={err} />
        {note && <p className="small muted" role="status">{note}</p>}
      </div>
      <div className="inc-row-side small">
        <span className="muted">{v ? `evaluated ${fmtWhen(v.evaluated_at)}` : "never evaluated"}</span>
        <Button size="sm" variant={v ? "outline" : "default"} disabled={busy} onClick={evaluate}>{busy ? "Evaluating…" : v ? "Evaluate again" : "Evaluate now"}</Button>
      </div>
    </li>
  );
}

function windowText(sec: number) {
  if (sec % 86400 === 0) return `${sec / 86400} day${sec === 86400 ? "" : "s"}`;
  if (sec % 3600 === 0) return `${sec / 3600} hour${sec === 3600 ? "" : "s"}`;
  return `${sec}s`;
}

function VerificationView({ v }: { v: Verification }) {
  const d = v.detail;
  return (
    <div className="inc-verify">
      {d.reasons?.length > 0 && <ul className="inc-reasons small">{d.reasons.map((x, i) => <li key={i}>{x}</li>)}</ul>}
      <div className="inc-table-wrap">
        <table className="inc-table small">
          <thead><tr><th>Criterion</th><th>Expected</th><th className="num">Before</th><th className="num">After, on targets</th><th className="num">After, elsewhere</th><th>Met</th></tr></thead>
          <tbody>
            {d.criteria?.map((c, i) => (
              <tr key={i}>
                <td className="mono">{c.indicator}</td><td>{c.expect}</td>
                <td className="num">{c.before_count}{c.before.length > 0 && <div><EvidenceList ids={c.before} max={2} /></div>}</td>
                <td className="num">{c.after_count}{c.after.length > 0 && <div><EvidenceList ids={c.after} max={2} /></div>}</td>
                <td className="num">{c.elsewhere_after_count}{c.elsewhere_after.length > 0 && <div><EvidenceList ids={c.elsewhere_after} max={2} /></div>}</td>
                <td>{c.met ? <Badge className="plain">met in held telemetry</Badge> : <Badge className="err">not met</Badge>}</td>
              </tr>))}
          </tbody>
        </table>
      </div>
      <div className="inc-table-wrap">
        <table className="inc-table small">
          <thead><tr><th>Target</th><th>Telemetry after the action</th><th>Reaches the window's end</th><th className="num">Untimed</th></tr></thead>
          <tbody>
            {d.coverage?.map(c => (
              <tr key={c.host}>
                <td>{c.host}</td>
                <td>{c.covered ? `${c.after_count} records, through ${fmtWhen(c.through_ms)}` : <span className="warn-text">none held</span>}</td>
                <td>{c.window_covered ? "yes" : <span className="warn-text">no: the rest of the window was not observed</span>}</td>
                <td className="num">{c.untimed}</td>
              </tr>))}
          </tbody>
        </table>
      </div>
      {d.truncated && <p className="warn-text small">The evaluation hit its record cap; counts are lower bounds.</p>}
    </div>
  );
}

function NewRemediation({ project, state, onDone, onCancel }: { project: Project; state: IncidentState; onDone: () => Promise<void>; onCancel?: () => void }) {
  const scopeHosts = state.incident.scope.hosts;
  const [action, setAction] = useState(state.remediation_actions[0] ?? "");
  const [targets, setTargets] = useState(scopeHosts.join(", "));
  const [identities, setIdentities] = useState("");
  const [at, setAt] = useState(toLocalInput(Date.now()));
  const [by, setBy] = useState("");
  const [note, setNote] = useState("");
  const [criteria, setCriteria] = useState<Criterion[]>([{ indicator: { name: "" }, expect: "absent" }]);
  const [windowN, setWindowN] = useState("24");
  const [unit, setUnit] = useState("3600");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const watchIndicators = state.watches.flatMap(w => w.indicators.map(i => ({ watch: w.name, i })));

  async function submit() {
    setBusy(true);
    setErr("");
    try {
      await incidentApi.registerRemediation(project.id, {
        action, targets: splitList(targets), identities: splitList(identities), performed_at: toRFC3339(at), performed_by: by.trim(), note,
        criteria: criteria.filter(c => c.indicator.name.trim()).map(c => ({ ...c, indicator: Object.fromEntries(Object.entries(c.indicator).filter(([, v]) => v)) as Criterion["indicator"] })),
        window_sec: Math.round(Number(windowN) * Number(unit)),
      });
      await onDone();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="inc-inline-form inc-form" id="new-remediation">
      <div className="inc-filters-grid">
        <label className="field"><span>What was done</span>
          <NativeSelect value={action} onChange={e => setAction(e.target.value)}>{state.remediation_actions.map(a => <option key={a} value={a}>{actionLabel(a)}</option>)}</NativeSelect>
        </label>
        <label className="field"><span>Target hosts</span><Input value={targets} placeholder="WS01, WS02" onChange={e => setTargets(e.target.value)} />
          {scopeHosts.length > 0 && <span className="muted small">Must be in scope: {scopeHosts.join(", ")}</span>}
        </label>
        <label className="field"><span>Reported as done at</span><Input type="datetime-local" value={at} onChange={e => setAt(e.target.value)} /></label>
        <label className="field"><span>Reported by</span><Input value={by} placeholder="who says they did it" onChange={e => setBy(e.target.value)} /></label>
      </div>
      <fieldset>
        <legend>What the telemetry should show afterwards</legend>
        {watchIndicators.length > 0 && (
          <div className="row small"><span className="muted">Reuse an indicator from a watch:</span>
            {watchIndicators.slice(0, 8).map(({ watch, i }) => (
              <button type="button" key={`${watch}-${i.name}`} className="inc-chip" onClick={() => setCriteria(cs => [...cs.filter(c => c.indicator.name), { indicator: i, expect: "absent" }])}>+ {i.name}</button>))}
          </div>)}
        {criteria.map((c, i) => (
          <div key={i} className="inc-criterion">
            <IndicatorEditor index={i} ind={c.indicator} onChange={ind => setCriteria(cs => cs.map((x, j) => j === i ? { ...x, indicator: ind } : x))}
              onRemove={criteria.length > 1 ? () => setCriteria(cs => cs.filter((_, j) => j !== i)) : undefined} />
            <label className="field inc-expect"><span>Expect it to be</span>
              <NativeSelect value={c.expect} onChange={e => setCriteria(cs => cs.map((x, j) => j === i ? { ...x, expect: e.target.value as Criterion["expect"] } : x))}>
                <option value="absent">absent from the targets</option>
                <option value="present">present on the targets (a control that should be observable)</option>
              </NativeSelect>
            </label>
          </div>))}
        <div className="row"><Button variant="outline" size="sm" onClick={() => setCriteria(cs => [...cs, { indicator: { name: "" }, expect: "absent" }])}>Add criterion</Button></div>
      </fieldset>
      <div className="row">
        <label className="field"><span>Observe for</span><Input type="number" min={1} value={windowN} onChange={e => setWindowN(e.target.value)} /></label>
        <label className="field"><span>&nbsp;</span>
          <NativeSelect value={unit} onChange={e => setUnit(e.target.value)}><option value="3600">hours</option><option value="86400">days</option></NativeSelect>
        </label>
        <span className="muted small">after the action. Telemetry that does not reach the end of this window is reported as a gap.</span>
      </div>
      <details className="inc-more-fields"><summary>Identities and a note</summary>
        <label className="field"><span>Identities affected</span><Input value={identities} onChange={e => setIdentities(e.target.value)} /></label>
        <label className="field"><span>Note</span><Textarea rows={2} value={note} onChange={e => setNote(e.target.value)} /></label>
      </details>
      <p className="muted small">A registration is history: a correction is a new registration with a note, never an edit.</p>
      <Refused text={err} />
      <div className="row">
        <Button disabled={busy || !by.trim() || !targets.trim()} onClick={submit}>{busy ? "Recording…" : "Register"}</Button>
        {onCancel && <Button variant="outline" disabled={busy} onClick={onCancel}>Cancel</Button>}
      </div>
    </div>
  );
}
