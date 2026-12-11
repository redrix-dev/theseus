import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useState } from "react";
import { Project } from "../../api";
import { IncidentState, Scope, incidentApi } from "../../incident";
import { Refused, errorText, splitList, toLocalInput, toRFC3339 } from "./shared";

// ScopeEditor changes what agents and watches may read. It submits the whole
// scope with one reason: the server journals the change as one act.
export function ScopeEditor({ project, state, onDone, onCancel, focusSources }: {
  project: Project; state: IncidentState; onDone: () => Promise<void>; onCancel: () => void; focusSources?: boolean;
}) {
  const cur = state.incident.scope;
  const [sources, setSources] = useState<string[]>(cur.sources);
  const [hosts, setHosts] = useState<string[]>(cur.hosts);
  const [hostDraft, setHostDraft] = useState("");
  const [identities, setIdentities] = useState(cur.identities.join(", "));
  const [from, setFrom] = useState(toLocalInput(cur.time_from));
  const [to, setTo] = useState(toLocalInput(cur.time_to));
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const known = Object.entries(state.host_counts).map(([h, bySrc]) => ({ host: h, n: Object.values(bySrc).reduce((a, b) => a + b, 0) }))
    .sort((a, b) => b.n - a.n);
  const has = (xs: string[], x: string) => xs.some(y => y.toLowerCase() === x.toLowerCase());
  const toggle = (xs: string[], x: string) => has(xs, x) ? xs.filter(y => y.toLowerCase() !== x.toLowerCase()) : [...xs, x];

  const lost = cur.sources.filter(s => !has(sources, s));
  async function submit() {
    setBusy(true);
    setErr("");
    const next: Scope = { sources, hosts, identities: splitList(identities), time_from: toRFC3339(from), time_to: toRFC3339(to) };
    try {
      await incidentApi.setScope(project.id, next, reason.trim());
      await onDone();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="inc-form">
      <fieldset>
        <legend>Granted sources</legend>
        {state.sources.length === 0 && <p className="muted small">No sources held yet. Import evidence first.</p>}
        <div className="inc-checks">
          {state.sources.map(s => (
            <label key={s.id} className="check">
              <Checkbox checked={has(sources, s.name)} autoFocus={focusSources} onCheckedChange={() => setSources(xs => toggle(xs, s.name))} />
              <span>{s.name} <span className="muted small">{s.records.toLocaleString()} records · {s.format}</span></span>
            </label>
          ))}
        </div>
        {lost.length > 0 && <p className="warn-text small">Revoking {lost.join(", ")}: agents and watches stop reading it. Records already cited stay in the record.</p>}
      </fieldset>
      <fieldset>
        <legend>Hosts</legend>
        <p className="muted small">Leave empty to allow every host in the granted sources.</p>
        <div className="inc-chips">
          {hosts.map(h => <button type="button" key={h} className="inc-chip on" onClick={() => setHosts(xs => toggle(xs, h))} aria-label={`Remove ${h}`}>{h} ×</button>)}
          {known.filter(k => !has(hosts, k.host)).slice(0, 24).map(k => (
            <button type="button" key={k.host} className="inc-chip" onClick={() => setHosts(xs => [...xs, k.host])}>+ {k.host} <span className="muted">{k.n}</span></button>
          ))}
        </div>
        <div className="row">
          <Input value={hostDraft} placeholder="Add a host not seen yet" onChange={e => setHostDraft(e.target.value)}
            onKeyDown={e => { if (e.key === "Enter" && hostDraft.trim()) { e.preventDefault(); setHosts(xs => toggle(xs, hostDraft.trim())); setHostDraft(""); } }} />
          <Button variant="outline" size="sm" disabled={!hostDraft.trim()} onClick={() => { setHosts(xs => toggle(xs, hostDraft.trim())); setHostDraft(""); }}>Add</Button>
        </div>
      </fieldset>
      <details className="inc-more-fields" open={!!(cur.time_from || cur.time_to || cur.identities.length)}>
        <summary>Time window and identities</summary>
        <div className="grid2">
          <label className="field"><span>From</span><Input type="datetime-local" value={from} onChange={e => setFrom(e.target.value)} /></label>
          <label className="field"><span>To</span><Input type="datetime-local" value={to} onChange={e => setTo(e.target.value)} /></label>
        </div>
        <label className="field"><span>Identities of interest</span>
          <Input value={identities} placeholder="e.g. CORP\\jdoe, svc_backup" onChange={e => setIdentities(e.target.value)} />
        </label>
        <p className="muted small">Identities are context for agents and the report; they do not restrict queries.</p>
      </details>
      <label className="field"><span>Reason (recorded in the journal)</span>
        <Textarea value={reason} disabled={busy} onChange={e => setReason(e.target.value)} placeholder="e.g. Sysmon export from WS02 arrived; adding it" />
      </label>
      <Refused text={err} />
      <div className="row">
        <Button disabled={busy || !reason.trim()} onClick={submit}>{busy ? "Recording…" : "Save scope"}</Button>
        <Button variant="outline" disabled={busy} onClick={onCancel}>Cancel</Button>
      </div>
    </div>
  );
}
