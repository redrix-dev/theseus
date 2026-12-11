import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { useState } from "react";
import { Project } from "../../api";
import { IncidentState, JournalEntry, fmtWhen, incidentApi } from "../../incident";
import { Markdown } from "../../markdown";
import { EvidenceList, Loading, Refused, Section, errorText } from "./shared";

const CATEGORIES = ["priority", "containment", "remediation", "verification", "risk"];

export function IncidentHandoff({ project, state, reload }: { project: Project; state: IncidentState; reload: () => Promise<void> }) {
  const [report, setReport] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");
  async function generate() {
    setLoading(true);
    setErr("");
    try {
      setReport(await incidentApi.report(project.id));
      await reload();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setLoading(false);
    }
  }
  const recs = state.notes.filter(n => n.kind === "recommendation").sort((a, b) => (a.priority || 99) - (b.priority || 99));
  const notes = state.notes.filter(n => n.kind === "annotation");
  return (
    <div className="inc-page">
      <Section title="Recommendations and notes" id="notes" hint="Written by you, labelled as yours in the report. A recommendation is a suggested action that has not been performed.">
        <NewNote project={project} reload={reload} />
        {recs.length > 0 && <ul className="inc-rows">
          {recs.map(n => (
            <li key={n.id} className="inc-row">
              <div className="inc-row-main">
                <p><Badge className="plain">{n.category}</Badge> {n.priority ? <span className="muted small">priority {n.priority}</span> : null} {n.disruptive && <Badge className="inferred">disruptive</Badge>}</p>
                <p className="inc-note-text">{n.text}</p>
              </div>
              <div className="inc-row-side small muted">{fmtWhen(n.created_at)}</div>
            </li>))}
        </ul>}
        {notes.length > 0 && <ul className="inc-rows">
          {notes.map(n => (
            <li key={n.id} className="inc-row"><div className="inc-row-main"><p className="inc-note-text">{n.text}</p></div><div className="inc-row-side small muted">annotation · {fmtWhen(n.created_at)}</div></li>))}
        </ul>}
      </Section>

      <Section title="Incident report" id="report"
        hint="Built from the record at the moment you generate it: every cited claim is re-verified against its stored record. Each generation or download is recorded in the journal."
        actions={<>
          <Button size="sm" disabled={loading} onClick={generate}>{loading ? "Building…" : report ? "Rebuild" : "Build the report"}</Button>
          <a className="inc-link-button" href={incidentApi.reportURL(project.id, "md")} download={`${project.name}-incident.md`}>Download Markdown</a>
          <a className="inc-link-button" href={incidentApi.reportURL(project.id, "json")} download={`${project.name}-incident.json`}>Download JSON</a>
        </>}>
        <Refused text={err} />
        {loading && !report && <Loading what="report" />}
        {report === null && !loading && <p className="muted">Not built yet. The report states what the telemetry shows, what was not examined, and which hosts had no records.</p>}
        {report !== null && <div className="md report inc-report"><Markdown text={report} /></div>}
      </Section>
    </div>
  );
}

function NewNote({ project, reload }: { project: Project; reload: () => Promise<void> }) {
  const [kind, setKind] = useState<"recommendation" | "annotation">("recommendation");
  const [category, setCategory] = useState("priority");
  const [priority, setPriority] = useState("");
  const [disruptive, setDisruptive] = useState(false);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  async function submit() {
    setBusy(true);
    setErr("");
    try {
      await incidentApi.addNote(project.id, kind === "recommendation"
        ? { kind, category, priority: Number(priority) || 0, disruptive, text: text.trim() }
        : { kind, text: text.trim() });
      setText("");
      await reload();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="inc-form inc-note-form">
      <div className="row">
        <div className="inc-segmented" role="radiogroup" aria-label="Note kind">
          {(["recommendation", "annotation"] as const).map(k => (
            <button key={k} type="button" role="radio" aria-checked={kind === k} className={kind === k ? "on" : ""} onClick={() => setKind(k)}>{k === "recommendation" ? "Recommendation" : "Annotation"}</button>))}
        </div>
        {kind === "recommendation" && <>
          <NativeSelect value={category} aria-label="Category" onChange={e => setCategory(e.target.value)}>{CATEGORIES.map(c => <option key={c} value={c}>{c}</option>)}</NativeSelect>
          <Input className="inc-narrow" type="number" min={1} max={9} value={priority} placeholder="Priority" aria-label="Priority, 1 is highest" onChange={e => setPriority(e.target.value)} />
          <label className="check"><Checkbox checked={disruptive} onCheckedChange={c => setDisruptive(!!c)} /><span>Disruptive</span></label>
        </>}
      </div>
      <Textarea value={text} rows={3} maxLength={4000} placeholder={kind === "recommendation" ? "e.g. Reset credentials for CORP\\jdoe; the token was used from 203.0.113.7" : "Context for the reader of the report"}
        onChange={e => setText(e.target.value)} />
      <Refused text={err} />
      <div className="row"><Button size="sm" disabled={busy || !text.trim()} onClick={submit}>{busy ? "Adding…" : kind === "recommendation" ? "Add recommendation" : "Add annotation"}</Button>
        <span className="muted small">{text.length}/4000</span></div>
    </div>
  );
}

export function IncidentJournal({ state }: { state: IncidentState }) {
  const [kind, setKind] = useState("");
  const [actor, setActor] = useState("");
  const [q, setQ] = useState("");
  const kinds = [...new Set(state.journal.map(e => e.kind))].sort();
  const actors = [...new Set(state.journal.map(e => e.actor))].sort();
  const needle = q.trim().toLowerCase();
  const rows = [...state.journal].reverse().filter(e => (!kind || e.kind === kind) && (!actor || e.actor === actor)
    && (!needle || `${e.reason} ${e.from} ${e.to} ${e.evidence.join(" ")}`.toLowerCase().includes(needle)));
  if (!state.journal) return <Loading what="journal" />;
  return (
    <div className="inc-page">
      <Section title="Journal" id="journal" hint="Every material change, in order. The database refuses edits and deletions of these rows.">
        <div className="inc-filters">
          <label className="field"><span>Kind</span><NativeSelect value={kind} onChange={e => setKind(e.target.value)}><option value="">All kinds</option>{kinds.map(k => <option key={k} value={k}>{k}</option>)}</NativeSelect></label>
          <label className="field"><span>Actor</span><NativeSelect value={actor} onChange={e => setActor(e.target.value)}><option value="">Everyone</option>{actors.map(a => <option key={a} value={a}>{a}</option>)}</NativeSelect></label>
          <label className="field"><span>Search</span><Input value={q} placeholder="reason, state or evidence id" onChange={e => setQ(e.target.value)} /></label>
        </div>
        <p className="muted small">{rows.length === state.journal.length ? `${rows.length} entries` : `${rows.length} of ${state.journal.length} entries`}</p>
        <ol className="inc-journal">
          {rows.map(e => <JournalRow key={e.id} e={e} />)}
        </ol>
      </Section>
    </div>
  );
}

function JournalRow({ e }: { e: JournalEntry }) {
  const refusal = e.kind.includes("refus");
  return (
    <li className={refusal ? "refusal" : ""}>
      <span className="inc-journal-time small muted">{fmtWhen(e.created_at)}</span>
      <span className="inc-journal-what">
        <span className="small"><Badge className={refusal ? "err" : "plain"}>{e.kind}</Badge> <span className="muted">{e.actor}</span>
          {(e.from || e.to) && <span className="mono small"> {e.from || "·"} → {e.to || "·"}</span>}</span>
        {e.reason && <span>{e.reason}</span>}
        {e.evidence.length > 0 && <EvidenceList ids={e.evidence} max={4} />}
      </span>
    </li>
  );
}
