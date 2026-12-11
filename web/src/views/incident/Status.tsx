import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { useState } from "react";
import { InferenceLabel, Project } from "../../api";
import { IncidentState, MODES, Mode, fmtAgo, incidentApi } from "../../incident";
import { AttentionItem, Page, attention, lastReadEscalation } from "./attention";
import { EvidenceList, Refused, Section, errorText } from "./shared";
import { ScopeEditor } from "./Scope";

export function IncidentStatus({ project, inference, state, reload, go, onNewThread }: {
  project: Project; inference?: InferenceLabel; state: IncidentState; reload: () => Promise<void>;
  go: (page: Page | "settings" | "thread", anchor?: string) => void; onNewThread: () => void;
}) {
  const [changing, setChanging] = useState<Mode | null>(null);
  const [editingScope, setEditingScope] = useState(false);
  const items = attention(state, project, inference, lastReadEscalation(project.id));
  const current = state.incident.mode;
  const lastMode = [...state.journal].reverse().find(e => e.kind === "mode");

  return (
    <div className="inc-page">
      <LifecycleRail current={current} since={lastMode?.created_at ?? state.incident.created_at} reason={lastMode?.reason}
        onPick={m => setChanging(m === current ? null : m)} picked={changing} />
      {changing && <ModeChange project={project} from={current} to={changing} onDone={async () => { setChanging(null); await reload(); }} onCancel={() => setChanging(null)} />}

      <div className="inc-status-grid">
        <Section title="Needs attention" id="attention"
          hint={items.length ? "Computed from the incident record; each item names the stage it belongs to." : undefined}>
          {items.length === 0
            ? <AllClear state={state} onNewThread={onNewThread} go={go} />
            : <AttentionList items={items} project={project} state={state} reload={reload} go={go} onScope={() => setEditingScope(true)} />}
        </Section>

        <div className="inc-facts">
          <Section title="Scope" id="scope" hint="What agents and watches may read. Only you change it."
            actions={!editingScope && <Button variant="outline" size="sm" onClick={() => setEditingScope(true)}>Edit scope</Button>}>
            {editingScope
              ? <ScopeEditor project={project} state={state} onDone={async () => { setEditingScope(false); await reload(); }} onCancel={() => setEditingScope(false)} />
              : <ScopeFacts state={state} />}
          </Section>
          <Section title="At a glance">
            <dl className="inc-glance">
              <div><dt>Telemetry held</dt><dd><b>{state.sources.reduce((n, s) => n + s.records, 0).toLocaleString()}</b> records in {state.sources.length} {state.sources.length === 1 ? "source" : "sources"}</dd></div>
              <div><dt>Granted</dt><dd>{state.incident.scope.sources.length} of {state.sources.length} sources</dd></div>
              <div><dt>Watching</dt><dd>{state.watches.filter(w => w.status === "active").length} active {state.watches.filter(w => w.status === "active").length === 1 ? "watch" : "watches"} · {state.collectors.filter(c => c.status === "active").length} collecting</dd></div>
              <div><dt>Escalations</dt><dd>{state.escalations.length} recorded</dd></div>
              <div><dt>Remediations</dt><dd>{state.remediations.length} reported · {state.remediations.filter(r => r.latest_verification).length} evaluated</dd></div>
            </dl>
          </Section>
          <Section title="Recently recorded" actions={<Button variant="outline" size="sm" onClick={() => go("journal")}>Open journal</Button>}>
            <ol className="inc-recent">
              {[...state.journal].reverse().slice(0, 6).map(e => (
                <li key={e.id}><span className="muted small">{fmtAgo(e.created_at)}</span> <span>{e.reason || `${e.kind} ${e.to}`}</span></li>
              ))}
              {state.journal.length === 0 && <li className="muted small">Nothing recorded yet.</li>}
            </ol>
          </Section>
        </div>
      </div>
    </div>
  );
}

function LifecycleRail({ current, since, reason, picked, onPick }: {
  current: Mode; since: number; reason?: string; picked: Mode | null; onPick: (m: Mode) => void;
}) {
  const idx = MODES.findIndex(m => m.id === current);
  return (
    <nav className="inc-rail" aria-label="Incident lifecycle">
      <ol>
        {MODES.map((m, i) => (
          <li key={m.id} className={i === idx ? "current" : i < idx ? "past" : ""} aria-current={i === idx ? "step" : undefined}>
            <button type="button" onClick={() => onPick(m.id)} aria-pressed={picked === m.id}
              title={i === idx ? "The incident's current mode" : `Move the incident to ${m.label}`}>
              <span className="inc-rail-label">{m.label}</span>
              <span className="inc-rail-job">{m.job}</span>
              {i === idx && <span className="inc-rail-since">Since {fmtAgo(since)}{reason ? `: ${reason}` : ""}</span>}
            </button>
          </li>
        ))}
      </ol>
    </nav>
  );
}

function ModeChange({ project, from, to, onDone, onCancel }: {
  project: Project; from: Mode; to: Mode; onDone: () => Promise<void>; onCancel: () => void;
}) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const label = (m: Mode) => MODES.find(x => x.id === m)!.label;
  async function submit() {
    setBusy(true);
    setErr("");
    try {
      await incidentApi.setMode(project.id, to, reason.trim());
      await onDone();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="inc-inline-form" role="group" aria-label={`Move to ${label(to)}`}>
      <p><b>Move the incident from {label(from)} to {label(to)}.</b> <span className="muted">The change and your reason are recorded in the journal; nothing outside THESEUS changes.</span></p>
      <label className="field"><span>Reason</span>
        <Textarea value={reason} autoFocus disabled={busy} placeholder={to === "watch" ? "e.g. initial access established; watching for recurrence while IT reimages WS01" : ""}
          onChange={e => setReason(e.target.value)} />
      </label>
      <Refused text={err} />
      <div className="row">
        <Button disabled={busy || !reason.trim()} onClick={submit}>{busy ? "Recording…" : `Move to ${label(to)}`}</Button>
        <Button variant="outline" disabled={busy} onClick={onCancel}>Cancel</Button>
      </div>
    </div>
  );
}

function AttentionList({ items, project, state, reload, go, onScope }: {
  items: AttentionItem[]; project: Project; state: IncidentState; reload: () => Promise<void>;
  go: (page: Page | "settings" | "thread", anchor?: string) => void; onScope: () => void;
}) {
  const [busy, setBusy] = useState<number | null>(null);
  const [err, setErr] = useState("");
  async function evaluate(id: number) {
    setBusy(id);
    setErr("");
    try {
      await incidentApi.evaluate(project.id, id);
      await reload();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(null);
    }
  }
  return (
    <div className="inc-attention">
      <Refused text={err} />
      {MODES.map(stage => {
        const group = items.filter(i => i.stage === stage.id);
        if (!group.length) return null;
        return (
          <div key={stage.id} className="inc-attention-group">
            <h3>{stage.label} <span className="muted">{group.length}</span>{stage.id === state.incident.mode && <Badge className="plain">current</Badge>}</h3>
            <ul>
              {group.map(item => (
                <li key={item.key} className={`inc-item tone-${item.tone}`}>
                  <span className="inc-item-mark" aria-hidden="true" />
                  <div className="inc-item-body">
                    <p className="inc-item-title">{item.title}</p>
                    {item.detail && <p className="inc-item-detail">{item.detail}</p>}
                    {item.evidence && item.evidence.length > 0 && <EvidenceList ids={item.evidence} max={4} />}
                  </div>
                  <div className="inc-item-actions">
                    {item.evaluate !== undefined && <Button size="sm" disabled={busy === item.evaluate} onClick={() => evaluate(item.evaluate!)}>{busy === item.evaluate ? "Evaluating…" : "Evaluate now"}</Button>}
                    {item.scope && <Button size="sm" variant="outline" onClick={onScope}>Grant in scope</Button>}
                    {item.go && <Button size="sm" variant="outline" onClick={() => go(item.go!.page, item.go!.anchor)}>{item.go.label}</Button>}
                  </div>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </div>
  );
}

function AllClear({ state, onNewThread, go }: { state: IncidentState; onNewThread: () => void; go: (p: Page | "thread", a?: string) => void }) {
  const next: Record<Mode, { text: string; action: React.ReactNode }> = {
    investigate: { text: "Telemetry is granted and every scoped host has records. Ask THESEUS a question in a thread: answers are claims tied to stored records, and a proof is checked against them.", action: <Button size="sm" onClick={onNewThread}>Start an investigation thread</Button> },
    watch: { text: "Watches are running and their sources answer. New escalations will appear here.", action: <Button size="sm" variant="outline" onClick={() => go("watch")}>Open Watch</Button> },
    handoff: { text: "Review the report before it goes to responders.", action: <Button size="sm" variant="outline" onClick={() => go("handoff")}>Open the report</Button> },
    verify: { text: "Register what responders report having done, with the criteria telemetry can check.", action: <Button size="sm" variant="outline" onClick={() => go("recovery", "new-remediation")}>Register a remediation</Button> },
  };
  const n = next[state.incident.mode];
  return (
    <div className="inc-clear">
      <p><b>Nothing computed needs you right now.</b> {n.text}</p>
      <p className="muted small">This list reflects only what THESEUS holds: activity in telemetry it does not have cannot appear here.</p>
      {n.action}
    </div>
  );
}

function ScopeFacts({ state }: { state: IncidentState }) {
  const s = state.incident.scope;
  const window = s.time_from || s.time_to ? `${s.time_from ? new Date(s.time_from).toLocaleString() : "the beginning"} → ${s.time_to ? new Date(s.time_to).toLocaleString() : "now"}` : "No time bound";
  return (
    <dl className="inc-glance">
      <div><dt>Sources</dt><dd>{s.sources.length ? s.sources.map(x => <Badge key={x} className="plain">{x}</Badge>) : <span className="warn-text">none granted: agents can read nothing</span>}</dd></div>
      <div><dt>Hosts</dt><dd>{s.hosts.length ? s.hosts.map(x => <Badge key={x} className="plain">{x}</Badge>) : <span className="muted">every host in the granted sources</span>}</dd></div>
      <div><dt>Window</dt><dd>{window}</dd></div>
      {s.identities.length > 0 && <div><dt>Identities</dt><dd>{s.identities.join(", ")}</dd></div>}
    </dl>
  );
}
