import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { useCallback, useEffect, useRef, useState } from "react";
import { Project } from "../../api";
import { EvRecord, EvidenceFilter, EvidencePage, ImportResult, Indicator, IncidentState, fmtWhen, incidentApi, isEvidenceId } from "../../incident";
import { Loading, RecordView, Refused, Section, errorText, toRFC3339, useInspector } from "./shared";
import { ScopeEditor } from "./Scope";

export function IncidentEvidence({ project, state, reload, onWatchFor }: {
  project: Project; state: IncidentState; reload: () => Promise<void>; onWatchFor: (ind: Indicator) => void;
}) {
  const [granting, setGranting] = useState(false);
  const [adding, setAdding] = useState(state.sources.length === 0);
  const granted = new Set(state.incident.scope.sources.map(s => s.toLowerCase()));
  return (
    <div className="inc-page">
      <Section title="Sources" id="sources" hint="Each import or collector is one source. Records are stored with their original bytes and SHA-256 and cannot be edited."
        actions={<>
          {state.sources.length > 0 && !granting && <Button variant="outline" size="sm" onClick={() => setGranting(true)}>Change grants</Button>}
          {!adding && <Button size="sm" onClick={() => setAdding(true)}>Add evidence</Button>}
        </>}>
        {granting && <ScopeEditor project={project} state={state} focusSources onDone={async () => { setGranting(false); await reload(); }} onCancel={() => setGranting(false)} />}
        {state.sources.length === 0
          ? <p className="muted">No telemetry held yet. Add an export below; it is stored exactly as received.</p>
          : <SourceTable state={state} granted={granted} />}
      </Section>
      {adding && <AddEvidence project={project} state={state} onDone={reload} onClose={state.sources.length ? () => setAdding(false) : undefined} />}
      {state.sources.length > 0 && <RecordBrowser project={project} state={state} onWatchFor={onWatchFor} />}
    </div>
  );
}

function SourceTable({ state, granted }: { state: IncidentState; granted: Set<string> }) {
  return (
    <div className="inc-table-wrap">
      <table className="inc-table">
        <thead><tr><th>Source</th><th className="num">Records</th><th>Time covered</th><th>Gaps</th><th>Access</th></tr></thead>
        <tbody>
          {state.sources.map(s => {
            const col = state.collectors.find(c => c.source === s.name);
            return (
              <tr key={s.id}>
                <td>
                  <b>{s.name}</b>
                  <div className="muted small">{s.format} · {col ? `collector on ${col.path}` : s.file_name || s.acquisition}</div>
                  {s.notes && <div className="small inc-source-notes">{s.notes}</div>}
                </td>
                <td className="num">{s.records.toLocaleString()}{s.duplicates > 0 && <div className="muted small">{s.duplicates} duplicate{s.duplicates === 1 ? "" : "s"} skipped</div>}</td>
                <td className="small">{s.time_min ? <>{fmtWhen(s.time_min)}<br />→ {fmtWhen(s.time_max)}</> : <span className="muted">no usable timestamps</span>}</td>
                <td className="small">
                  {s.untimed > 0 && <div>{s.untimed} without a usable time</div>}
                  {s.rejected.length > 0 && (
                    <details><summary>{s.rejected.length} could not be read</summary>
                      <ul className="inc-rejected">{s.rejected.slice(0, 50).map((r, i) => <li key={i}><span className="mono">{r.ref}</span> {r.reason}</li>)}</ul>
                      {s.rejected.length > 50 && <p className="muted">and {s.rejected.length - 50} more</p>}
                    </details>)}
                  {!s.untimed && !s.rejected.length && <span className="muted">none recorded</span>}
                </td>
                <td>{granted.has(s.name.toLowerCase()) ? <Badge className="proven">Granted</Badge> : <Badge className="open">Held, not granted</Badge>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

const slug = (name: string) => name.toLowerCase().replace(/\.[a-z0-9]+$/, "").replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);

function AddEvidence({ project, state, onDone, onClose }: {
  project: Project; state: IncidentState; onDone: () => Promise<void>; onClose?: () => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [format, setFormat] = useState(state.formats[0]?.id ?? "");
  const [notes, setNotes] = useState("");
  const [grant, setGrant] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState<ImportResult | null>(null);
  const [scenario, setScenario] = useState(state.scenarios[0] ?? "");
  const desc = state.formats.find(f => f.id === format);
  const nameTaken = state.sources.some(s => s.name === name);

  async function run(fn: () => Promise<ImportResult>) {
    setBusy(true);
    setErr("");
    setDone(null);
    try {
      const r = await fn();
      setDone(r);
      setFile(null);
      setName("");
      await onDone();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Section title="Add evidence" id="add-evidence" hint="An import is one transaction: all of the file's records and its grant land together, or nothing does."
      actions={onClose && <Button variant="outline" size="sm" onClick={onClose}>Close</Button>}>
      <div className="inc-form inc-add">
        <label className="inc-drop">
          <input type="file" onChange={e => { const f = e.target.files?.[0] ?? null; setFile(f); if (f && !name) setName(slug(f.name)); }} />
          <span>{file ? <><b>{file.name}</b> <span className="muted">{(file.size / 1024).toFixed(1)} KB</span></> : <>Choose an export file <span className="muted">(up to 64 MB)</span></>}</span>
        </label>
        <div className="grid2">
          <label className="field"><span>Format</span>
            <NativeSelect value={format} onChange={e => setFormat(e.target.value)}>
              {state.formats.map(f => <option key={f.id} value={f.id}>{f.name}</option>)}
            </NativeSelect>
          </label>
          <label className="field"><span>Source name</span>
            <Input value={name} placeholder="e.g. ws01-sysmon" onChange={e => setName(e.target.value.toLowerCase())} aria-invalid={nameTaken || undefined} />
            <span className="muted small">{nameTaken ? "A source with this name exists; pick another." : "Lowercase letters, digits, - and _. It becomes part of every evidence id."}</span>
          </label>
        </div>
        {desc && <p className="inc-adapter small"><b>{desc.name}</b> {desc.constraints} <span className="muted">Validated: {desc.validated}</span></p>}
        <label className="field"><span>What this source cannot see <span className="muted">(optional, shown wherever its records are used)</span></span>
          <Textarea value={notes} rows={2} onChange={e => setNotes(e.target.value)} placeholder="e.g. Sysmon on WS01 only; log rolled over before 03:00, so earlier events are missing" />
        </label>
        <label className="check"><Checkbox checked={grant} onCheckedChange={c => setGrant(!!c)} /><span>Grant it to the incident now, so agents and watches can read it</span></label>
        <Refused text={err} />
        {done && <p className="inc-done" role="status">
          Stored <b>{done.source.records.toLocaleString()}</b> records in <b>{done.source.name}</b>
          {done.duplicates.length > 0 && <>; {done.duplicates.length} already held and skipped</>}
          {done.source.rejected?.length > 0 && <>; {done.source.rejected.length} could not be read (kept with reasons)</>}
          {done.granted ? "; granted." : "; held, not granted."}
        </p>}
        <div className="row">
          <Button disabled={busy || !file || !name || nameTaken} onClick={() => run(() => incidentApi.importFile(project.id, file!, { name, format, notes, grant }))}>
            {busy ? "Importing…" : "Import"}
          </Button>
        </div>
        {state.scenarios.length > 0 && (
          <details className="inc-more-fields">
            <summary>Try it with a synthetic demo scenario</summary>
            <p className="muted small">Loads fabricated telemetry, clearly named demo-…, into this incident. Use it to learn the workflow, not in a real case.</p>
            <div className="row">
              <NativeSelect value={scenario} onChange={e => setScenario(e.target.value)}>
                {state.scenarios.map(s => <option key={s} value={s}>{s}</option>)}
              </NativeSelect>
              <Button variant="outline" size="sm" disabled={busy || !scenario} onClick={() => run(() => incidentApi.importDemo(project.id, scenario))}>Load demo</Button>
            </div>
          </details>
        )}
      </div>
    </Section>
  );
}

const PAGE = 50;

function RecordBrowser({ project, state, onWatchFor }: { project: Project; state: IncidentState; onWatchFor: (ind: Indicator) => void }) {
  const [draft, setDraft] = useState<EvidenceFilter>({ order: "time" });
  const [filter, setFilter] = useState<EvidenceFilter>({ order: "time" });
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<EvidencePage | null>(null);
  const [err, setErr] = useState("");
  const [selected, setSelected] = useState<EvRecord | null>(null);
  const [jump, setJump] = useState("");
  const { open } = useInspector();
  const generation = useRef(0);
  const total = state.sources.reduce((n, s) => n + s.records, 0);

  const load = useCallback(async () => {
    const g = ++generation.current;
    try {
      const p = await incidentApi.evidence(project.id, { ...filter, offset, limit: PAGE });
      if (g !== generation.current) return;
      setPage(p);
      setErr("");
    } catch (e) {
      if (g === generation.current) setErr(errorText(e));
    }
  }, [project.id, filter, offset]);
  useEffect(() => { load(); }, [load, total]);

  const set = (k: keyof EvidenceFilter, v: string) => setDraft(d => ({ ...d, [k]: v }));
  const apply = () => { setOffset(0); setFilter({ ...draft, from: toRFC3339(draft.from ?? ""), to: toRFC3339(draft.to ?? "") }); };
  const hosts = Object.keys(state.host_counts).sort();
  const active = Object.entries(filter).filter(([k, v]) => v && k !== "order" && k !== "desc").length;

  return (
    <Section title="Records" id="records" hint={`${total.toLocaleString()} held across every source, granted or not. Reading here records nothing.`}
      actions={<form className="row" onSubmit={e => { e.preventDefault(); if (isEvidenceId(jump.trim())) open(jump.trim()); }}>
        <Input className="mono inc-jump" value={jump} placeholder="ev:source:12" aria-label="Open an evidence id" onChange={e => setJump(e.target.value)} />
        <Button variant="outline" size="sm" type="submit" disabled={!isEvidenceId(jump.trim())}>Open</Button>
      </form>}>
      <form className="inc-filters" onSubmit={e => { e.preventDefault(); apply(); }}>
        <label className="field"><span>Source</span>
          <NativeSelect value={draft.source ?? ""} onChange={e => set("source", e.target.value)}>
            <option value="">All sources</option>
            {state.sources.map(s => <option key={s.id} value={s.name}>{s.name}</option>)}
          </NativeSelect>
        </label>
        <label className="field"><span>Host</span>
          <NativeSelect value={draft.host ?? ""} onChange={e => set("host", e.target.value)}>
            <option value="">All hosts</option>
            {hosts.map(h => <option key={h} value={h}>{h}</option>)}
          </NativeSelect>
        </label>
        <label className="field"><span>Process image contains</span><Input value={draft.image ?? ""} onChange={e => set("image", e.target.value)} /></label>
        <label className="field"><span>Command line contains</span><Input value={draft.command ?? ""} onChange={e => set("command", e.target.value)} /></label>
        <details className="inc-more-fields inc-filters-more">
          <summary>More filters</summary>
          <div className="inc-filters-grid">
            <label className="field"><span>User</span><Input value={draft.user ?? ""} onChange={e => set("user", e.target.value)} /></label>
            <label className="field"><span>Category</span><Input value={draft.category ?? ""} onChange={e => set("category", e.target.value)} /></label>
            <label className="field"><span>Event code</span><Input value={draft.event_code ?? ""} onChange={e => set("event_code", e.target.value)} /></label>
            <label className="field"><span>Destination IP</span><Input value={draft.dst_ip ?? ""} onChange={e => set("dst_ip", e.target.value)} /></label>
            <label className="field"><span>File path contains</span><Input value={draft.file ?? ""} onChange={e => set("file", e.target.value)} /></label>
            <label className="field"><span>Registry key contains</span><Input value={draft.registry ?? ""} onChange={e => set("registry", e.target.value)} /></label>
            <label className="field"><span>From</span><Input type="datetime-local" value={draft.from ?? ""} onChange={e => set("from", e.target.value)} /></label>
            <label className="field"><span>To</span><Input type="datetime-local" value={draft.to ?? ""} onChange={e => set("to", e.target.value)} /></label>
            <label className="field"><span>Order</span>
              <NativeSelect value={`${draft.order ?? ""}${draft.desc ? "-desc" : ""}`} onChange={e => { const [o, d] = e.target.value.split("-"); setDraft(x => ({ ...x, order: o, desc: d ? "1" : "" })); }}>
                <option value="time">Event time, oldest first</option>
                <option value="time-desc">Event time, newest first</option>
                <option value="">Order received</option>
              </NativeSelect>
            </label>
          </div>
          <p className="muted small">Time filters leave out records without a usable timestamp.</p>
        </details>
        <div className="row inc-filters-go">
          <Button type="submit" size="sm">Apply</Button>
          {active > 0 && <Button type="button" variant="outline" size="sm" onClick={() => { setDraft({ order: "time" }); setOffset(0); setFilter({ order: "time" }); }}>Clear {active} {active === 1 ? "filter" : "filters"}</Button>}
        </div>
      </form>
      <Refused text={err} onRetry={load} />
      <div className={`inc-browser ${selected ? "has-selection" : ""}`}>
        <div className="inc-table-wrap">
          {!page ? <Loading what="records" /> : page.records.length === 0
            ? <p className="muted inc-empty-rows">No record matches these filters.</p>
            : (
              <table className="inc-table inc-records">
                <thead><tr><th>Time</th><th>Host</th><th>What</th><th>Evidence id</th></tr></thead>
                <tbody>
                  {page.records.map(r => (
                    <tr key={r.evidence_id} className={selected?.evidence_id === r.evidence_id ? "selected" : ""} onClick={() => setSelected(r)}>
                      <td className="small nowrap">{r.time_ms ? fmtWhen(r.time_ms) : <span className="muted">untimed</span>}</td>
                      <td className="small">{r.host || <span className="muted">—</span>}</td>
                      <td className="inc-what">
                        <span className="small muted">{[r.category, r.event_code].filter(Boolean).join(" · ")}</span>
                        <span className="mono">{r.command_line || r.image || [r.dst_ip, r.dst_port].filter(Boolean).join(":") || r.registry_key || r.file_path || r.raw.slice(0, 120)}</span>
                      </td>
                      <td><button type="button" className="inc-ev" aria-pressed={selected?.evidence_id === r.evidence_id} onClick={e => { e.stopPropagation(); setSelected(r); }}>{r.evidence_id}</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>)}
          {page && (page.offset > 0 || page.more) && (
            <div className="row inc-pager">
              <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => setOffset(o => Math.max(0, o - PAGE))}>Previous</Button>
              <span className="muted small">Records {offset + 1}–{offset + page.records.length}</span>
              <Button variant="outline" size="sm" disabled={!page.more} onClick={() => setOffset(o => o + PAGE)}>Next</Button>
            </div>)}
        </div>
        {selected && (
          <aside className="inc-inspector" aria-label="Selected record">
            <div className="row"><b className="mono small">{selected.evidence_id}</b><span className="spacer" /><Button variant="outline" size="sm" onClick={() => setSelected(null)}>Close</Button></div>
            <RecordView projectId={project.id} evidenceId={selected.evidence_id} record={selected} onWatchFor={onWatchFor} />
          </aside>)}
      </div>
    </Section>
  );
}
