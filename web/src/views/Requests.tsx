import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { KeyboardEvent, useEffect, useRef, useState } from "react";
import { api, Breakdown, Call, fmtCost, fmtTime, fmtTokens, Project } from "../api";
import "./requests.css";

type Scope = "thread" | "all";

export function RequestsView({ ws, threadId, onOpenThread }: {
  ws: Project; threadId: string; onOpenThread: (id: string) => void;
}) {
  const [scope, setScope] = useState<Scope>("all");
  const scopedThread = scope === "thread" ? threadId : undefined;

  return (
    <section className="view requests-view" aria-label="Requests">
      <div className="requests-toolbar">
        <span className="small muted">Request scope</span>
        <ToggleGroup aria-label="Request scope" value={[scope]} size="sm" spacing={1}
          onValueChange={([value]) => { if (value === "thread" || value === "all") setScope(value); }}>
          {([["thread", "This thread"], ["all", "Project"]] as const).map(([value, label]) => (
            <ToggleGroupItem key={value} value={value}>{label}</ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      <RequestLog key={JSON.stringify([ws.id, scopedThread])} projectId={ws.id} threadId={scopedThread} onOpenThread={onOpenThread} />
    </section>
  );
}

function RequestLog({ projectId, threadId, onOpenThread }: {
  projectId: string; threadId?: string; onOpenThread: (id: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [outcome, setOutcome] = useState("");
  const [calls, setCalls] = useState<Call[] | null>(null);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const inspector = useRef<HTMLElement>(null);
  const back = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLElement>(null);

  useEffect(() => {
    if (threadId === "") return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const load = async () => {
      try {
        const next = await api.calls(projectId, threadId);
        if (active) {
          setCalls(next ?? []);
          setError("");
        }
      } catch (error) {
        if (active) setError(String(error));
      } finally {
        if (active) timer = setTimeout(load, 4000);
      }
    };
    load();
    return () => { active = false; clearTimeout(timer); };
  }, [projectId, threadId]);

  const needle = query.trim().toLowerCase();
  const matches = (calls ?? []).filter((call) => {
    if (outcome === "error" && !call.error) return false;
    if (outcome === "recovered" && !call.recovered_calls) return false;
    return !needle || [call.agent, call.model, call.profile, call.thread_id, call.run_id]
      .some((value) => value?.toLowerCase().includes(needle));
  });
  const selected = matches.find((call) => call.id === selectedId);
  const total = matches.reduce(
    (sum, call) => ({
      input: sum.input + call.input_tokens,
      output: sum.output + call.output_tokens,
      cost: sum.cost + call.cost_usd,
      recovered: sum.recovered + call.recovered_calls,
    }),
    { input: 0, output: 0, cost: 0, recovered: 0 },
  );

  function navigate(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (!calls || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const last = matches.length - 1;
    const offsets = { ArrowDown: Math.min(index + 1, last), ArrowUp: Math.max(index - 1, 0), Home: 0, End: last };
    if (!Object.hasOwn(offsets, event.key)) return;
    event.preventDefault();
    const nextIndex = offsets[event.key as keyof typeof offsets];
    setSelectedId(matches[nextIndex].id);
    event.currentTarget.closest("table")?.querySelectorAll<HTMLButtonElement>(".request-call-button")[nextIndex]?.focus();
  }

  function inspect(id: number) {
    setSelectedId(id);
    setInspecting(true);
    requestAnimationFrame(() => {
      if (!back.current?.getClientRects().length) return;
      inspector.current?.focus({ preventScroll: true });
      inspector.current?.scrollIntoView({ block: "start" });
    });
  }

  function returnToList() {
    setInspecting(false);
    requestAnimationFrame(() => list.current?.querySelector<HTMLButtonElement>('.request-call-button[aria-pressed="true"]')?.focus());
  }

  return (
    <div className={`requests-log${inspecting && selected ? " inspecting" : ""}`}>
      <div className="row">
          <Input className="request-search" type="text" aria-label="Search recorded requests"
            placeholder="Agent, model, profile, thread or run…" value={query} onChange={(e) => setQuery(e.target.value)} />
          <NativeSelect aria-label="Request outcome" style={{ width: 154 }} value={outcome} onChange={(e) => setOutcome(e.target.value)}>
            <option value="">All outcomes</option>
            <option value="error">Errors</option>
            <option value="recovered">Recovered calls</option>
          </NativeSelect>
          {(query || outcome) && <Button variant="outline" size="sm" onClick={() => { setQuery(""); setOutcome(""); }}>Clear filters</Button>}
      </div>
      {calls && <>
        <div className="small muted receipt-toolbar" role="status">
          Showing {matches.length} of {calls.length} loaded requests{calls.length === 500 ? " · latest 500" : ""}
          {total.recovered > 0 && ` · ${total.recovered} tool calls recovered from text`}
        </div>
        <div className="request-metrics">
          {Object.entries({"Matching calls": matches.length, "Total input": fmtTokens(total.input),
            "Total output": fmtTokens(total.output), "Total cost": fmtCost(total.cost)}).map(([label, value]) =>
              <div key={label}><span>{label}</span><strong>{value}</strong></div>
          )}
        </div>
      </>}
      {error && <div className="requests-error err small" role="status">Couldn’t refresh the call log. {error}</div>}
      <div className="requests-split">
        <section className="requests-pane requests-list" aria-label="Model calls" ref={list}>
          {matches.length ? (
            <Table>
              <TableHeader><TableRow><TableHead>Call</TableHead><TableHead>Input</TableHead><TableHead>Output</TableHead><TableHead>Time</TableHead><TableHead>Cost</TableHead></TableRow></TableHeader>
              <TableBody>
                {matches.map((call, index) => (
                  <TableRow key={call.id} className={selected?.id === call.id ? "selected" : ""} onClick={() => inspect(call.id)}>
                    <TableCell>
                      <Button variant="plain" type="button" className="request-call-button" aria-pressed={selected?.id === call.id}
                        tabIndex={call.id === (selected?.id ?? matches[0].id) ? 0 : -1}
                        onKeyDown={(event) => navigate(event, index)}>
                        <span className="request-call-identity">
                          <b>{call.agent || "Model call"}</b>
                          {call.error && <Badge className="err">Error</Badge>}
                          {call.recovered_calls > 0 && <Badge className="inferred">Recovered {call.recovered_calls}</Badge>}
                        </span>
                        <span className="muted">#{call.id} · {call.model} · {fmtTime(call.created_at)}</span>
                        <span className="muted request-mobile-usage">{fmtTokens(call.input_tokens)} in · {fmtTokens(call.output_tokens)} out · {call.duration_ms.toLocaleString()} ms</span>
                      </Button>
                    </TableCell>
                    <TableCell>{fmtTokens(call.input_tokens)}</TableCell>
                    <TableCell>{fmtTokens(call.output_tokens)}</TableCell>
                    <TableCell>{call.duration_ms.toLocaleString()} ms</TableCell>
                    <TableCell>{fmtCost(call.cost_usd)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <p className="empty" role="status">
              {threadId === "" ? "Select a thread or switch to Project." :
                error ? "The call log will retry automatically." :
                calls?.length ? "No requests match these filters." : calls ? "No model calls in this scope yet." : "Loading calls…"}
            </p>
          )}
        </section>
        <section className="requests-pane request-inspector" aria-label="Request inspector" tabIndex={-1} ref={inspector}>
          {selected ? <>
            <Button variant="outline" size="sm" type="button" ref={back} className="request-back" onClick={returnToList}>Back to requests</Button>
            <CallInspector key={selected.id} selected={selected} onOpenThread={onOpenThread} />
          </> : (
            <div className="empty">
              <h2>Request inspector</h2>
              <p>Select a call to review its context and payloads.</p>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

type CallDetail = { call: Call; breakdown: Breakdown };

function CallInspector({ selected, onOpenThread }: { selected: Call; onOpenThread: (id: string) => void }) {
  const [detail, setDetail] = useState<CallDetail | null>(null);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const id = selected.id;

  useEffect(() => {
    let active = true;
    api.call(id).then(
      (detail) => { if (active) setDetail(detail); },
      (error) => { if (active) setError(String(error)); },
    );
    return () => { active = false; };
  }, [id, attempt]);

  const call = detail?.call ?? selected;
  return (
    <>
      <header className="request-inspector-header">
        <div className="row">
          <h2>{call.agent || "Model call"}</h2>
          <span className="muted mono">#{id}</span>
          {call.error && <Badge className="err">Error</Badge>}
        </div>
        <div className="muted small request-model">{call.model || call.profile || "Model unavailable"}</div>
        <div className="request-inspector-meta small">
          <span>Reported tokens · {fmtTokens(call.input_tokens)} in · {fmtTokens(call.output_tokens)} out</span>
          {call.cache_read_tokens > 0 && <span>{fmtTokens(call.cache_read_tokens)} cached</span>}
          <span>{call.duration_ms.toLocaleString()} ms</span>
          <span>{fmtCost(call.cost_usd)}</span>
        </div>
      </header>
      <div className="request-inspector-body">
        {call.error && <p className="request-call-error err small">{call.error}</p>}
        {call.thread_id && <div className="request-origin">
          <Button variant="outline" size="sm" type="button" onClick={() => onOpenThread(call.thread_id)}>Open originating thread</Button>
          {call.profile && <span className="small muted">Model profile · {call.profile}</span>}
        </div>}
        {detail ? (
          <>
            <ContextBreakdown breakdown={detail.breakdown} />
            <Payload title="Raw request" value={call.request} />
            <Payload title="Raw response" value={call.response} initiallyOpen />
          </>
        ) : error ? (
          <div className="row" role="status">
            <span className="err small">Couldn’t load the call. {error}</span>
            <Button variant="outline" size="sm" onClick={() => { setError(""); setAttempt(attempt + 1); }}>Retry</Button>
          </div>
        ) : <p className="muted small" role="status">Loading payloads…</p>}
      </div>
    </>
  );
}

function ContextBreakdown({ breakdown }: { breakdown: Breakdown }) {
  const sections = breakdown.sections ?? [];
  if (!sections.length) return null;
  const max = Math.max(1, ...sections.map((section) => section.tokens));
  const estimate = Object.values(breakdown.totals).reduce((sum, tokens) => sum + tokens, 0);
  return (
    <section className="request-breakdown">
      <h3>Estimated context for this call</h3>
      <p className="muted small">{fmtTokens(estimate)} estimated tokens · characters ÷ 4</p>
      <div className="bars">
        {sections.map((section, index) => (
          <div className="bar" key={index} title={`${section.label} · ${section.chars} characters`}>
            <span className="label">{section.label}</span>
            <span className="track" aria-hidden="true">
              <span className="fill request-context-fill" style={{ width: `${(100 * section.tokens) / max}%` }} />
            </span>
            <span className="muted">{fmtTokens(section.tokens)}</span>
          </div>
        ))}
      </div>
    </section>
  );
}

function Payload({ title, value, initiallyOpen = false }: { title: string; value: unknown; initiallyOpen?: boolean }) {
  const [open, setOpen] = useState(initiallyOpen);
  const [status, setStatus] = useState("");
  const text = JSON.stringify(value, null, 2);
  return (
    <section className="request-payload">
      <div className="request-payload-header">
        <h3><Button variant="plain" type="button" className="request-disclosure" aria-expanded={open} onClick={() => setOpen(!open)}>
          <span aria-hidden="true">{open ? "▾" : "▸"}</span> {title}
        </Button></h3>
        <span className="muted small" role="status">{status}</span>
        <Button variant="outline" size="sm" type="button" disabled={text === undefined} aria-label={`Copy ${title.toLowerCase()}`}
          onClick={async () => {
            if (text === undefined) return;
            try {
              await navigator.clipboard.writeText(text);
              setStatus("Copied");
            } catch {
              setOpen(true);
              setStatus("Copy failed. Select the text to copy it.");
            }
          }}>Copy</Button>
      </div>
      {open && <pre tabIndex={0} aria-label={title}>{text ?? "No payload recorded."}</pre>}
    </section>
  );
}
