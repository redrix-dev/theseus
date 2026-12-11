import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { createContext, ReactNode, useCallback, useContext, useEffect, useRef, useState } from "react";
import { EvRecord, Indicator, IncidentState, incidentApi, fmtWhen } from "../../incident";

// ---- loading ----------------------------------------------------------------

// useIncident polls the incident: watches and collectors change on the
// server's own tick, so a page left open stays current without a reload.
export function useIncident(projectId: string) {
  const [state, setState] = useState<IncidentState | null>(null);
  const [error, setError] = useState("");
  const generation = useRef(0);
  const reload = useCallback(async () => {
    const g = ++generation.current;
    try {
      const s = await incidentApi.state(projectId);
      if (g !== generation.current) return;
      setState(s);
      setError("");
    } catch (e) {
      if (g === generation.current) setError(errorText(e));
    }
  }, [projectId]);
  useEffect(() => {
    reload();
    const t = setInterval(reload, 5000);
    return () => { clearInterval(t); generation.current++; };
  }, [reload]);
  return { state, error, reload };
}

export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

// Refused shows the server's own words. A refusal is a rule doing its job;
// the operator needs the rule, not "something went wrong".
export function Refused({ text, onRetry }: { text: string; onRetry?: () => void }) {
  if (!text) return null;
  return (
    <div className="inc-refused" role="alert">
      <span className="inc-refused-label">Refused</span>
      <span>{text}</span>
      {onRetry && <Button variant="outline" size="sm" onClick={onRetry}>Retry</Button>}
    </div>
  );
}

export function Loading({ what }: { what: string }) {
  return <div className="inc-loading" role="status" aria-label={`Loading ${what}`}><span /><span /><span /></div>;
}

// ---- the record inspector ---------------------------------------------------

type InspectorApi = { open: (evidenceId: string) => void; watchFor?: (ind: Indicator) => void };
const InspectorContext = createContext<InspectorApi>({ open: () => {} });

// InspectorProvider lets any evidence id anywhere open the stored record. The
// record is fetched again on open, so the digest is re-checked by the server
// at the moment the operator reads it, not trusted from a list.
export function InspectorProvider({ projectId, onWatchFor, children }: {
  projectId: string; onWatchFor?: (ind: Indicator) => void; children: ReactNode;
}) {
  const [eid, setEid] = useState<string | null>(null);
  const trigger = useRef<HTMLElement | null>(null);
  const open = useCallback((id: string) => {
    trigger.current = document.activeElement as HTMLElement | null;
    setEid(id);
  }, []);
  return (
    <InspectorContext.Provider value={{ open, watchFor: onWatchFor }}>
      {children}
      <Dialog open={eid !== null} onOpenChange={o => { if (!o) setEid(null); }}>
        <DialogContent className="inc-sheet max-h-[100dvh] overflow-y-auto sm:max-w-2xl" finalFocus={trigger}>
          <DialogHeader>
            <DialogTitle className="mono">{eid}</DialogTitle>
            <DialogDescription>The stored record exactly as it was received.</DialogDescription>
          </DialogHeader>
          {eid && <RecordView projectId={projectId} evidenceId={eid} onWatchFor={onWatchFor && (ind => { setEid(null); onWatchFor(ind); })} />}
        </DialogContent>
      </Dialog>
    </InspectorContext.Provider>
  );
}

export const useInspector = () => useContext(InspectorContext);

export function EvidenceLink({ id }: { id: string }) {
  const { open } = useInspector();
  return <button type="button" className="inc-ev" onClick={() => open(id)} title="Open the stored record">{id}</button>;
}

export function EvidenceList({ ids, max = 6 }: { ids: string[]; max?: number }) {
  const [all, setAll] = useState(false);
  if (!ids.length) return <span className="muted small">no records</span>;
  const shown = all ? ids : ids.slice(0, max);
  return (
    <span className="inc-ev-list">
      {shown.map(id => <EvidenceLink key={id} id={id} />)}
      {ids.length > max && !all && <button type="button" className="inc-more" onClick={() => setAll(true)}>+{ids.length - max} more</button>}
    </span>
  );
}

const FIELDS: [keyof EvRecord, string][] = [
  ["event_time", "Event time"], ["host", "Host"], ["user", "User"], ["category", "Category"], ["event_code", "Event code"],
  ["provider", "Provider"], ["image", "Image"], ["command_line", "Command line"], ["pid", "PID"], ["ppid", "Parent PID"],
  ["parent_image", "Parent image"], ["parent_command_line", "Parent command line"], ["file_path", "File"], ["file_hash", "File hash"],
  ["src_ip", "Source IP"], ["src_port", "Source port"], ["dst_ip", "Destination IP"], ["dst_port", "Destination port"],
  ["dst_host", "Destination host"], ["registry_key", "Registry key"], ["original_id", "Original id"],
];

// An indicator built from a record: the fields a responder most often watches
// for. Nothing is created until they review it and submit the watch form.
export function indicatorFrom(r: EvRecord): Indicator {
  const ind: Indicator = { name: (r.image?.split(/[\\/]/).pop() || r.category || "record").toLowerCase().replace(/[^a-z0-9_-]+/g, "-").slice(0, 40) || "indicator" };
  if (r.image) ind.image_like = r.image.split(/[\\/]/).pop();
  else if (r.dst_ip) { ind.dst_ip = r.dst_ip; if (r.dst_port) ind.dst_port = r.dst_port; }
  else if (r.registry_key) ind.registry_like = r.registry_key;
  else if (r.file_path) ind.file_like = r.file_path;
  return ind;
}

export function RecordView({ projectId, evidenceId, record: given, onWatchFor }: {
  projectId: string; evidenceId: string; record?: EvRecord; onWatchFor?: (ind: Indicator) => void;
}) {
  const [got, setGot] = useState<{ record: EvRecord; intact: boolean } | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    let live = true;
    setGot(null);
    setErr("");
    incidentApi.record(projectId, evidenceId).then(r => live && setGot(r), e => live && setErr(errorText(e)));
    return () => { live = false; };
  }, [projectId, evidenceId]);
  const r = got?.record ?? given;
  if (err) return <Refused text={err} />;
  if (!r) return <Loading what="record" />;
  const present = FIELDS.filter(([k]) => r[k]);
  return (
    <div className="inc-record">
      <div className="inc-record-head">
        {got ? (got.intact
          ? <Badge className="proven">Digest re-checked · intact</Badge>
          : <Badge className="err">Digest does not match the stored bytes</Badge>)
          : <Badge className="plain">Checking digest…</Badge>}
        <span className="muted small">{r.source} · {r.raw_ref} · time {r.time_confidence}</span>
        {onWatchFor && <Button variant="outline" size="sm" className="ml-auto" onClick={() => onWatchFor(indicatorFrom(r))}>Watch for this</Button>}
      </div>
      <dl className="inc-fields">
        {present.map(([k, label]) => (
          <div key={k}><dt>{label}</dt><dd className={k === "event_time" || k === "category" || k === "host" || k === "user" ? "" : "mono"}>{String(r[k])}</dd></div>
        ))}
        {present.length === 0 && <div><dt>Normalized fields</dt><dd className="muted">none: the adapter could not read any; the raw record below is complete</dd></div>}
        <div><dt>Ingested</dt><dd>{fmtWhen(r.ingested_at)}</dd></div>
      </dl>
      <div className="inc-raw-label"><span>Raw record</span><span className="mono muted">SHA-256 {r.sha256}</span></div>
      <pre className="inc-raw mono">{r.raw}</pre>
    </div>
  );
}

// ---- recorded acts ----------------------------------------------------------

// ReasonDialog collects the reason every operator act is journaled with. It
// is a dialog because the act is recorded for good: the reason deserves
// focus, and the server's refusal stays visible beside the reason that drew it.
export function ReasonDialog({ open, title, description, confirm, destructive, onClose, onSubmit }: {
  open: boolean; title: string; description: ReactNode; confirm: string; destructive?: boolean;
  onClose: () => void; onSubmit: (reason: string) => Promise<void>;
}) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => { if (open) { setReason(""); setErr(""); } }, [open]);
  async function submit() {
    setBusy(true);
    setErr("");
    try {
      await onSubmit(reason.trim());
      onClose();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog open={open} onOpenChange={o => { if (!o && !busy) onClose(); }}>
      <DialogContent showCloseButton={false}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <label className="field"><span>Reason (recorded in the journal)</span>
          <Textarea value={reason} disabled={busy} autoFocus onChange={e => setReason(e.target.value)}
            onKeyDown={e => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && reason.trim()) void submit(); }} />
        </label>
        <Refused text={err} />
        <DialogFooter>
          <DialogClose render={<Button variant="outline" disabled={busy} />}>Cancel</DialogClose>
          <Button variant={destructive ? "destructive" : "default"} disabled={busy || !reason.trim()} onClick={submit}>
            {busy ? "Recording…" : confirm}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// Section is a titled band of the page: a heading, an optional line saying
// what it is for, actions on the right, and its rows. No card chrome.
export function Section({ title, hint, actions, children, id }: {
  title: string; hint?: ReactNode; actions?: ReactNode; children: ReactNode; id?: string;
}) {
  return (
    <section className="inc-section" id={id} aria-labelledby={id ? `${id}-h` : undefined}>
      <header>
        <div>
          <h2 id={id ? `${id}-h` : undefined}>{title}</h2>
          {hint && <p className="muted small">{hint}</p>}
        </div>
        {actions && <div className="inc-section-actions">{actions}</div>}
      </header>
      {children}
    </section>
  );
}

// toRFC3339 turns a datetime-local value into RFC 3339 in the browser's zone.
export function toRFC3339(local: string): string {
  if (!local) return "";
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? local : d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function toLocalInput(rfc?: string | number): string {
  if (!rfc) return "";
  const d = new Date(rfc);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export const splitList = (s: string) => s.split(/[,\n]/).map(x => x.trim()).filter(Boolean);
