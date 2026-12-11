import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { useEffect, useState } from "react";
import { Project } from "../../api";
import { Collector, Indicator, IncidentState, INDICATOR_FIELDS, Watch, WatchHit, conditionLabel, fmtAgo, fmtWhen, incidentApi } from "../../incident";
import { lastReadEscalation, markEscalationsRead } from "./attention";
import { EvidenceLink, EvidenceList, Loading, ReasonDialog, Refused, Section, errorText, toRFC3339 } from "./shared";

type StatusAct = { kind: "watch" | "collector"; id: number; name: string; to: string };

export function IncidentWatch({ project, state, reload, prefill, onPrefillUsed, onOpenThread }: {
  project: Project; state: IncidentState; reload: () => Promise<void>; prefill?: Indicator; onPrefillUsed: () => void; onOpenThread: (id: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [creating, setCreating] = useState(!!prefill);
  const [collecting, setCollecting] = useState(false);
  const [act, setAct] = useState<StatusAct | null>(null);
  const [readUpTo, setReadUpTo] = useState(() => lastReadEscalation(project.id));
  useEffect(() => { if (prefill) setCreating(true); }, [prefill]);

  async function tick() {
    setBusy(true);
    setErr("");
    try {
      await incidentApi.tick(project.id);
      await reload();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  const newest = Math.max(0, ...state.escalations.map(e => e.id));
  const escalations = [...state.escalations].sort((a, b) => b.id - a.id);

  return (
    <div className="inc-page">
      <div className="inc-toolbar">
        <p className="muted small">Watches are evaluated by code on the server's schedule. A model is involved only when an escalation wakes one, within the watch's budget, and it is handed evidence ids, never record text.</p>
        <Button variant="outline" size="sm" disabled={busy} onClick={tick}>{busy ? "Checking…" : "Check now"}</Button>
      </div>
      <Refused text={err} />

      <Section title="Escalations" id="escalations" hint="Conditions that held during a watch run. They stay in the record; marking them read only affects this browser."
        actions={newest > readUpTo && <Button variant="outline" size="sm" onClick={() => { markEscalationsRead(project.id, newest); setReadUpTo(newest); }}>Mark all read</Button>}>
        {escalations.length === 0
          ? <p className="muted">No escalations recorded. {state.watches.length === 0 ? "Define a watch below to start." : "Watches have not seen a defined condition hold."}</p>
          : <ul className="inc-rows">
            {escalations.map(e => {
              const w = state.watches.find(x => x.id === e.watch_id);
              return (
                <li key={e.id} className={`inc-row ${e.id > readUpTo ? "unread" : ""}`}>
                  <div className="inc-row-main">
                    <p><b>{conditionLabel(e.condition)}</b>{e.hosts.length > 0 && <> on {e.hosts.join(", ")}</>} {e.id > readUpTo && <Badge className="inferred">new</Badge>}</p>
                    <p className="small">{e.detail}</p>
                    <EvidenceList ids={e.evidence} />
                  </div>
                  <div className="inc-row-side small">
                    <span>{w ? `“${w.name}”` : `watch #${e.watch_id}`}</span>
                    <span className="muted">{fmtWhen(e.created_at)}</span>
                    <span className="muted">{wakeText(e.wake_status)}</span>
                    {e.thread_id && <Button variant="outline" size="sm" onClick={() => onOpenThread(e.thread_id)}>Open the woken thread</Button>}
                  </div>
                </li>
              );
            })}
          </ul>}
      </Section>

      <Section title="Watches" id="watches" hint="Each watch reads records that arrive after its cursor and matches them against its indicators."
        actions={!creating && <Button size="sm" onClick={() => setCreating(true)}>New watch</Button>}>
        {creating && <NewWatch project={project} state={state} prefill={prefill} onDone={async () => { setCreating(false); onPrefillUsed(); await reload(); }} onCancel={() => { setCreating(false); onPrefillUsed(); }} />}
        {state.watches.length === 0 && !creating && <p className="muted">No watches. A watch turns an indicator you established into a check on every new record.</p>}
        <ul className="inc-rows">
          {state.watches.map(w => <WatchRow key={w.id} project={project} w={w} reload={reload} onStatus={to => setAct({ kind: "watch", id: w.id, name: w.name, to })} />)}
        </ul>
      </Section>

      <Section title="Collectors" id="collectors" hint="A collector reads a growing line-format file in the inbox folder from where it last stopped. It never writes to the file."
        actions={!collecting && <Button size="sm" variant="outline" onClick={() => setCollecting(true)}>New collector</Button>}>
        {collecting && <NewCollector project={project} state={state} reload={reload} onClose={() => setCollecting(false)} />}
        {state.collectors.length === 0 && <p className="muted">No collectors. Static imports never receive new records, so a watch on them can only see what is already held.</p>}
        <ul className="inc-rows">
          {state.collectors.map(c => <CollectorRow key={c.id} c={c} onStatus={to => setAct({ kind: "collector", id: c.id, name: c.source, to })} />)}
        </ul>
      </Section>

      <ReasonDialog open={act !== null} destructive={act?.to === "cancelled"}
        title={act ? `${verb(act.to)} ${act.kind} “${act.name}”` : ""}
        description={act?.to === "cancelled" ? `Cancelling is final: a cancelled ${act.kind} cannot be resumed. Its history stays in the record.` : `The change and your reason are recorded in the journal.`}
        confirm={act ? verb(act.to) : ""} onClose={() => setAct(null)}
        onSubmit={async reason => {
          if (!act) return;
          if (act.kind === "watch") await incidentApi.setWatch(project.id, act.id, act.to, reason);
          else await incidentApi.setCollector(project.id, act.id, act.to, reason);
          await reload();
        }} />
    </div>
  );
}

const verb = (to: string) => ({ paused: "Pause", active: "Resume", cancelled: "Cancel" } as Record<string, string>)[to] ?? to;

function wakeText(s: string) {
  if (s === "not_requested") return "no model woken";
  if (s === "woken") return "a model was woken";
  if (s === "budget_exhausted") return "wake budget used up; no model woken";
  return s.replaceAll("_", " ");
}

function indicatorText(i: Indicator) {
  const parts = INDICATOR_FIELDS.filter(f => i[f.key]).map(f => `${f.label.toLowerCase()} ${i[f.key]}`);
  return parts.join(", ") || "no fields";
}

function WatchRow({ project, w, reload, onStatus }: { project: Project; w: Watch; reload: () => Promise<void>; onStatus: (to: string) => void }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [hits, setHits] = useState<WatchHit[] | null>(null);
  const [showHits, setShowHits] = useState(false);
  const live = w.status === "active" || w.status === "paused";
  async function run() {
    setBusy(true);
    setErr("");
    try {
      await incidentApi.runWatch(project.id, w.id);
      await reload();
      if (showHits) setHits(await incidentApi.hits(project.id, w.id));
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  async function toggleHits() {
    const next = !showHits;
    setShowHits(next);
    if (next) {
      setHits(null);
      try { setHits(await incidentApi.hits(project.id, w.id)); } catch (e) { setErr(errorText(e)); setShowHits(false); }
    }
  }
  return (
    <li className="inc-row">
      <div className="inc-row-main">
        <p><b>{w.name}</b> <Badge className={w.status === "active" ? "proven" : w.status === "paused" ? "inferred" : "open"}>{w.status}</Badge>
          {w.outage.length > 0 && <Badge className="err">source unavailable: {w.outage.join(", ")}</Badge>}</p>
        <ul className="inc-indicators small">
          {w.indicators.map(i => <li key={i.name}><span className="mono">{i.name}</span>: {indicatorText(i)}</li>)}
          {w.critical_sources.length > 0 && <li>Critical sources: {w.critical_sources.join(", ")}{w.max_silence_sec ? `, silent for more than ${w.max_silence_sec}s counts as unavailable` : ""}</li>}
        </ul>
        {w.last_error && <p className="err small">Last run failed: {w.last_error}</p>}
        <Refused text={err} />
        {showHits && (hits === null ? <Loading what="hits" /> : hits.length === 0 ? <p className="muted small">No matching records yet.</p> : (
          <ul className="inc-hits small">{hits.slice(-50).reverse().map(h => <li key={h.id}><span className="mono">{h.indicator}</span> <EvidenceLink id={h.evidence_id} /> {h.host} <span className="muted">{h.time_ms ? fmtWhen(h.time_ms) : "untimed"}</span></li>)}</ul>))}
      </div>
      <div className="inc-row-side small">
        <span>Every {w.interval_sec}s · last ran {fmtAgo(w.last_run_at)}</span>
        <span className="muted">{w.scanned.toLocaleString()} records read</span>
        <span className="muted">{w.auto_wake ? `wakes a model: ${w.wakes_used}/${w.max_wakes} used` : "never wakes a model"}</span>
        {w.expires_at > 0 && <span className="muted">expires {fmtWhen(w.expires_at)}</span>}
        <div className="row">
          <Button variant="outline" size="sm" onClick={toggleHits}>{showHits ? "Hide hits" : "Hits"}</Button>
          {w.status === "active" && <Button variant="outline" size="sm" disabled={busy} onClick={run}>{busy ? "Running…" : "Run now"}</Button>}
          {w.status === "active" && <Button variant="outline" size="sm" onClick={() => onStatus("paused")}>Pause</Button>}
          {w.status === "paused" && <Button variant="outline" size="sm" onClick={() => onStatus("active")}>Resume</Button>}
          {live && <Button variant="outline" size="sm" onClick={() => onStatus("cancelled")}>Cancel</Button>}
        </div>
      </div>
    </li>
  );
}

function IndicatorEditor({ ind, onChange, onRemove, index }: { ind: Indicator; onChange: (i: Indicator) => void; onRemove?: () => void; index: number }) {
  const set = Object.keys(ind).filter(k => k !== "name" && ind[k as keyof Indicator]);
  const [more, setMore] = useState(set.some(k => !["host", "image_like", "command_like"].includes(k)));
  const fields = more ? INDICATOR_FIELDS : INDICATOR_FIELDS.filter(f => ["host", "image_like", "command_like"].includes(f.key));
  return (
    <fieldset className="inc-indicator">
      <legend>Indicator {index + 1}</legend>
      <div className="inc-filters-grid">
        <label className="field"><span>Name</span><Input value={ind.name} placeholder="e.g. dropper" onChange={e => onChange({ ...ind, name: e.target.value.toLowerCase() })} /></label>
        {fields.map(f => (
          <label key={f.key} className="field"><span>{f.label}</span>
            <Input value={ind[f.key] ?? ""} placeholder={f.hint} onChange={e => onChange({ ...ind, [f.key]: e.target.value })} />
          </label>
        ))}
      </div>
      <div className="row">
        {!more && <Button variant="outline" size="sm" onClick={() => setMore(true)}>More fields</Button>}
        {onRemove && <Button variant="outline" size="sm" onClick={onRemove}>Remove indicator</Button>}
        <span className="muted small">Every field you fill must match (case-insensitive; “contains” fields match a substring).</span>
      </div>
    </fieldset>
  );
}

export { IndicatorEditor };

function NewWatch({ project, state, prefill, onDone, onCancel }: {
  project: Project; state: IncidentState; prefill?: Indicator; onDone: () => Promise<void>; onCancel: () => void;
}) {
  const [name, setName] = useState(prefill?.name ? `watch-${prefill.name}`.slice(0, 40) : "");
  const [indicators, setIndicators] = useState<Indicator[]>([prefill ?? { name: "" }]);
  const [critical, setCritical] = useState<string[]>([]);
  const [fromStart, setFromStart] = useState(false);
  const [interval, setInterval_] = useState("60");
  const [silence, setSilence] = useState("");
  const [expires, setExpires] = useState("");
  const [wake, setWake] = useState(false);
  const [maxWakes, setMaxWakes] = useState("3");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => { if (prefill) { setIndicators([prefill]); setName(`watch-${prefill.name}`.slice(0, 40)); } }, [prefill]);

  async function submit() {
    setBusy(true);
    setErr("");
    try {
      await incidentApi.createWatch(project.id, {
        name: name.trim(), indicators: indicators.filter(i => i.name.trim()).map(i => Object.fromEntries(Object.entries(i).filter(([, v]) => v)) as unknown as Indicator),
        critical_sources: critical, max_silence_sec: Number(silence) || 0, interval_sec: Number(interval) || 60,
        expires_at: toRFC3339(expires), max_wakes: wake ? Number(maxWakes) || 0 : 0, auto_wake: wake, from_start: fromStart, reason: reason.trim(),
      });
      await onDone();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="inc-inline-form inc-form" id="new-watch">
      {prefill && <p className="small">Indicator filled in from the record you were reading. Review every field: a watch matches exactly what you submit.</p>}
      <label className="field"><span>Watch name</span><Input value={name} autoFocus={!prefill} placeholder="e.g. upd-recurrence" onChange={e => setName(e.target.value.toLowerCase())} /></label>
      {indicators.map((ind, i) => (
        <IndicatorEditor key={i} index={i} ind={ind} onChange={n => setIndicators(xs => xs.map((x, j) => j === i ? n : x))}
          onRemove={indicators.length > 1 ? () => setIndicators(xs => xs.filter((_, j) => j !== i)) : undefined} />
      ))}
      <div className="row"><Button variant="outline" size="sm" disabled={indicators.length >= 20} onClick={() => setIndicators(xs => [...xs, { name: "" }])}>Add indicator</Button></div>
      <label className="check"><Checkbox checked={fromStart} onCheckedChange={c => setFromStart(!!c)} /><span>Also check every record already held <span className="muted">(otherwise only records that arrive from now on)</span></span></label>
      <details className="inc-more-fields">
        <summary>Schedule, source health and model wakes</summary>
        <div className="inc-filters-grid">
          <label className="field"><span>Check every (seconds)</span><Input type="number" min={10} value={interval} onChange={e => setInterval_(e.target.value)} /></label>
          <label className="field"><span>Expires</span><Input type="datetime-local" value={expires} onChange={e => setExpires(e.target.value)} /></label>
        </div>
        <fieldset>
          <legend>Critical sources</legend>
          <p className="muted small">Escalate when one of these stops answering{state.collectors.length ? "" : " (only collectors can go silent; static imports always count as unavailable)"}.</p>
          <div className="inc-checks">
            {state.sources.map(s => <label key={s.id} className="check"><Checkbox checked={critical.includes(s.name)} onCheckedChange={() => setCritical(xs => xs.includes(s.name) ? xs.filter(x => x !== s.name) : [...xs, s.name])} /><span>{s.name}</span></label>)}
          </div>
          {critical.length > 0 && <label className="field"><span>Silent for longer than (seconds) counts as unavailable</span><Input type="number" min={0} value={silence} placeholder="0 = only failed polls" onChange={e => setSilence(e.target.value)} /></label>}
        </fieldset>
        <label className="check"><Checkbox checked={wake} onCheckedChange={c => setWake(!!c)} /><span>Wake a model on escalation, within a budget</span></label>
        {wake && <label className="field"><span>Most model wakes for this watch (1–20)</span><Input type="number" min={1} max={20} value={maxWakes} onChange={e => setMaxWakes(e.target.value)} /></label>}
      </details>
      <label className="field"><span>Reason (recorded in the journal)</span><Textarea value={reason} onChange={e => setReason(e.target.value)} placeholder="e.g. watching for the dropper's return after WS01 is reimaged" /></label>
      <Refused text={err} />
      <div className="row">
        <Button disabled={busy || !name.trim() || !reason.trim()} onClick={submit}>{busy ? "Recording…" : "Start watch"}</Button>
        <Button variant="outline" disabled={busy} onClick={onCancel}>Cancel</Button>
      </div>
    </div>
  );
}

function CollectorRow({ c, onStatus }: { c: Collector; onStatus: (to: string) => void }) {
  return (
    <li className="inc-row">
      <div className="inc-row-main">
        <p><b>{c.source}</b> <Badge className={c.status !== "active" ? "open" : c.healthy ? "proven" : "err"}>{c.status !== "active" ? c.status : c.healthy ? "healthy" : "not healthy"}</Badge></p>
        <p className="small"><span className="mono">{c.path}</span> · {c.adapter?.name || c.format}</p>
        <p className={`small ${c.healthy ? "muted" : "err"}`}>{c.health}</p>
        {c.last_error && <p className="err small">Last error: {c.last_error}</p>}
      </div>
      <div className="inc-row-side small">
        <span>{c.lines.toLocaleString()} lines read</span>
        <span className="muted">polled {fmtAgo(c.last_poll_at)} · new data {fmtAgo(c.last_new_at)}</span>
        <div className="row">
          {c.status === "active" && <Button variant="outline" size="sm" onClick={() => onStatus("paused")}>Pause</Button>}
          {c.status === "paused" && <Button variant="outline" size="sm" onClick={() => onStatus("active")}>Resume</Button>}
          {c.status !== "cancelled" && <Button variant="outline" size="sm" onClick={() => onStatus("cancelled")}>Cancel</Button>}
        </div>
      </div>
    </li>
  );
}

function NewCollector({ project, state, reload, onClose }: { project: Project; state: IncidentState; reload: () => Promise<void>; onClose: () => void }) {
  const [source, setSource] = useState("");
  const [format, setFormat] = useState(state.line_formats[0] ?? "");
  const [path, setPath] = useState("");
  const [notes, setNotes] = useState("");
  const [grant, setGrant] = useState(true);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  async function submit() {
    setBusy(true);
    setErr("");
    try {
      await incidentApi.createCollector(project.id, { source: source.trim(), format, path: path.trim(), notes, grant, reason: reason.trim() });
      onClose();
      await reload();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="inc-inline-form inc-form inc-collector-form">
      {!state.inbox_configured && <p className="warn-text small">This server has no inbox folder configured, so no path can be accepted. Start it with -inbox &lt;dir&gt;.</p>}
      <div className="inc-filters-grid">
        <label className="field"><span>Source name</span><Input value={source} placeholder="e.g. ws01-live" onChange={e => setSource(e.target.value.toLowerCase())} /></label>
        <label className="field"><span>Line format</span>
          <NativeSelect value={format} onChange={e => setFormat(e.target.value)}>{state.line_formats.map(f => <option key={f} value={f}>{f}</option>)}</NativeSelect>
        </label>
        <label className="field"><span>File, relative to the inbox</span><Input className="mono" value={path} placeholder="ws01/sysmon.jsonl" onChange={e => setPath(e.target.value)} /></label>
      </div>
      <label className="field"><span>What this source cannot see <span className="muted">(optional)</span></span><Input value={notes} onChange={e => setNotes(e.target.value)} /></label>
      <label className="check"><Checkbox checked={grant} onCheckedChange={x => setGrant(!!x)} /><span>Grant it to the incident</span></label>
      <label className="field"><span>Reason (recorded in the journal)</span><Textarea value={reason} rows={2} onChange={e => setReason(e.target.value)} /></label>
      <Refused text={err} />
      <div className="row">
        <Button disabled={busy || !source.trim() || !path.trim() || !reason.trim()} onClick={submit}>{busy ? "Recording…" : "Start collecting"}</Button>
        <Button variant="outline" disabled={busy} onClick={onClose}>Cancel</Button>
      </div>
    </div>
  );
}
