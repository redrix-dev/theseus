import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { ConfirmAction } from "@/components/confirm-action";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { CSSProperties, useEffect, useMemo, useRef, useState } from "react";
import { api, Coverage, DeckEvent, fmtCost, fmtTokens } from "../api";
import { outcomeLabel } from "../labels";
import { usePack } from "../pack";
import { Markdown } from "../markdown";

import "./threads.css";

interface Props {
  threadId: string;
  running: boolean;
  onChange: () => void;
  onDelete: () => void | Promise<void>;
  onNewThread: () => void;
}

type Item =
  | { type: "event"; ev: DeckEvent }
  | { type: "worker"; agent: string; start: DeckEvent; items: DeckEvent[]; end?: DeckEvent };

const focusKinds = {
  Conversation: new Set(["user", "text", "thinking"]),
  Evidence: new Set(["fact", "claim", "question", "review", "coverage", "finding"]),
};
type Focus = "All activity" | keyof typeof focusKinds;
const transcriptFilters: Focus[] = ["Conversation", "Evidence", "All activity"];

function callKey(ev: DeckEvent) {
  return JSON.stringify([ev.run_id, ev.agent, ev.payload.id]);
}

// Group the flat event log: a worker's events nest under its worker_start,
// even when several workers run in parallel and their events interleave.
function build(events: DeckEvent[]): Item[] {
  const out: Item[] = [];
  const groups = new Map<string, Extract<Item, { type: "worker" }>>();
  for (const ev of events) {
    if (ev.agent.startsWith("worker-")) {
      if (ev.kind === "worker_start") {
        const g = { type: "worker" as const, agent: ev.agent, start: ev, items: [] as DeckEvent[] };
        groups.set(ev.agent, g);
        out.push(g);
      } else if (ev.kind === "worker_end") {
        const g = groups.get(ev.agent);
        if (g) g.end = ev;
      } else {
        groups.get(ev.agent)?.items.push(ev);
      }
      continue;
    }
    out.push({ type: "event", ev });
  }
  return out;
}

type Worker = { agent: string; start?: DeckEvent; end?: DeckEvent; events: DeckEvent[] };
type RunActivity = {
  id: string;
  createdAt: number;
  title?: string;
  ended: boolean;
  workers: Map<string, Worker>;
  coverage: Coverage[];
};

// Worker labels are reused between runs. Keep the history grouped by both
// run and agent so interleaved events stay with the worker that emitted them.
function buildActivity(events: DeckEvent[]) {
  const runs = new Map<string, RunActivity>();
  for (const ev of events) {
    if (!ev.run_id && ev.kind !== "coverage" && !ev.agent.startsWith("worker-")) continue;
    let run = runs.get(ev.run_id);
    if (!run) {
      run = { id: ev.run_id, createdAt: ev.created_at, ended: false, workers: new Map(), coverage: [] };
      runs.set(ev.run_id, run);
    }
    if (ev.kind === "objective" || ev.kind === "case") run.title = ev.payload.title;
    if (ev.kind === "run_end") run.ended = true;
    if (ev.kind === "coverage") {
      run.coverage.push(ev.payload);
      continue;
    }
    if (ev.agent.startsWith("worker-")) {
      let worker = run.workers.get(ev.agent);
      if (!worker) {
        worker = { agent: ev.agent, events: [] };
        run.workers.set(ev.agent, worker);
      }
      if (ev.kind === "worker_start") worker.start = ev;
      else if (ev.kind === "worker_end") worker.end = ev;
      else worker.events.push(ev);
    }
  }
  return Array.from(runs.values()).reverse();
}

function pretty(v: unknown): string {
  if (typeof v === "string") {
    try {
      return JSON.stringify(JSON.parse(v), null, 2);
    } catch {
      return v;
    }
  }
  return JSON.stringify(v, null, 2);
}

function shortName(n: string) {
  return n.replace(/^mcp__[^_]+__/, "");
}

function ToolCard({ use, result }: { use: DeckEvent; result?: DeckEvent }) {
  const p = use.payload;
  const r = result?.payload;
  const arg = useMemo(() => {
    const v = p.input ?? {};
    const first = Object.entries(v)[0];
    return first ? `${first[0]}=${String(JSON.stringify(first[1])).slice(0, 60)}` : "";
  }, [p.input]);
  return (
    <details className={`tool ${r?.is_error ? "error" : ""}`}>
      <summary>
        <span className="name">{shortName(p.name)}</span>
        <span className="muted small mono">{arg}</span>
        <span className="spacer" />
        {!r && <span className="dot" />}
        {r?.is_error && <Badge className="err">error</Badge>}
        {r && !r.is_error && <span className="muted small">{fmtTokens(Math.ceil(r.chars / 4))} tok</span>}
      </summary>
      <div className="body">
        <div className="small muted mono">{p.name}</div>
        <pre>{pretty(p.input)}</pre>
        {r && <pre>{r.text}{r.chars > r.text.length ? `\n… (${r.chars} chars total)` : ""}</pre>}
      </div>
    </details>
  );
}

function Events({
  evs,
  live,
  liveAgent = "lead",
  reasoning,
  results,
}: {
  evs: DeckEvent[];
  live?: string;
  liveAgent?: string;
  reasoning?: string;
  results: Map<string, DeckEvent>;
}) {
  const pack = usePack();
  return (
    <>
      {evs.map((ev) => {
        const p = ev.payload;
        switch (ev.kind) {
          case "user":
            return (
              <div key={ev.id} className="msg-user">
                <div className="agent-label">Operator</div>
                <div className="msg-user-text">{p.text}</div>
              </div>
            );
          case "text":
            return (
              <div key={ev.id} className="msg-text">
                <div className="agent-label">{ev.agent}</div>
                <Markdown text={p.text} />
              </div>
            );
          case "thinking":
            return (
              <details key={ev.id} className="thinking">
                <summary>{ev.agent} · Reasoning</summary>
                <Markdown text={p.text} />
              </details>
            );
          case "tool_use":
            return <ToolCard key={ev.id} use={ev} result={results.get(callKey(ev))} />;
          case "fact": // rows recorded before the rename
          case "claim":
            return (
              <div key={ev.id} className="notice">
                <Badge className={`${p.confidence}`}>{p.confidence}</Badge> claim {p.id}
                {p.evidence_verified === true && <Badge className="proven">quote verified</Badge>}
                {p.evidence_verified === false && p.evidence && <Badge className="err">quote unverified</Badge>}
                {p.address ? ` @${p.address}` : ""}: {p.claim}
              </div>
            );
          case "finding":
            return (
              <div key={ev.id} className="notice">
                <Badge className={`sev-${p.assessment}`}>{p.assessment}</Badge> finding {p.id}: {p.title}
                <Badge className="plain">candidate</Badge>
              </div>
            );
          case "planner_round":
          case "plan": // rows recorded before the rename
            return (
              <div key={ev.id} className="notice">
                <Badge className="plain">planning</Badge> round {p.round}
                {p.questions?.length > 0 && <Badge className="open">{p.questions.length} new question{p.questions.length > 1 ? "s" : ""}</Badge>}
                {p.intents > 0 && <Badge className="worker">{p.intents} worker intent{p.intents > 1 ? "s" : ""}</Badge>}
                {p.done && <Badge className="proven">ready to prove</Badge>}
                {p.reason ? ` — ${p.reason}` : ""}
              </div>
            );
          case "case": // rows recorded before the rename
          case "objective":
            return (
              <div key={ev.id} className="notice">
                <Badge className="plain">objective</Badge> {p.title}
              </div>
            );
          case "coverage":
            return (
              <div key={ev.id} className="notice">
                <Badge className={`${p.outcome === "examined" ? "plain" : p.outcome === "needs_follow_up" ? "err" : "proven"}`}>
                  {outcomeLabel(pack, p.outcome)}
                </Badge>{" "}
                coverage {p.surface}
                {p.note ? ` — ${p.note}` : ""}
              </div>
            );
          case "question":
            return (
              <div key={ev.id} className="notice">
                <Badge className={`${p.status}`}>question {p.status}</Badge> #{p.id} {p.text}
                {p.repro?.length > 0 && <Badge className="proven">{p.repro.length} repro steps verified</Badge>}
              </div>
            );
          case "review":
            return (
              <div key={ev.id} className="notice">
                <Badge className={`${p.answers ? "proven" : "err"}`}>review {p.answers ? "passed" : "refused"}</Badge> question #
                {p.question_id}
                {p.missing ? ` — ${p.missing}` : ""}
              </div>
            );
          case "notice":
            return (
              <div key={ev.id} className="notice">
                ⓘ {p.text}
              </div>
            );
          case "error":
            return (
              <div key={ev.id} className="notice err">
                {p.error}
              </div>
            );
          case "run_end":
            return (
              <div key={ev.id} className="run-end">
                Run ended: <b>{p.reason}</b>
                {p.error ? ` — ${p.error}` : ""} · {p.turns ?? 0} turns ·{" "}
                {fmtTokens(p.usage?.input_tokens ?? 0)} in / {fmtTokens(p.usage?.output_tokens ?? 0)} out ·{" "}
                {fmtCost(p.cost_usd ?? 0)} · {Math.round(p.seconds ?? 0)}s
              </div>
            );
          default:
            return null;
        }
      })}
      {reasoning && <details className="thinking">
        <summary>{liveAgent} · Reasoning in progress</summary>
        <Markdown text={reasoning} streaming />
      </details>}
      {live && (
        <div className="msg-text">
          <div className="agent-label">{liveAgent}</div>
          <Markdown text={live} streaming />
        </div>
      )}
    </>
  );
}

function WorkerActivity({
  worker, running, live, results,
}: {
  worker: Worker;
  running: boolean;
  live?: string;
  results: Map<string, DeckEvent>;
}) {
  const end = worker.end?.payload;
  const reason = end?.reason;
  const status = reason === "completed" ? "Complete"
    : reason === "max_turns" ? "Turn limit"
    : reason ? String(reason).replaceAll("_", " ")
    : end ? "Ended" : running ? "Running" : "Interrupted";
  const badge = reason === "completed" ? "proven" : end?.error ? "err" : running && !end ? "worker" : "plain";
  const tools = worker.events.filter((ev) => ev.kind === "tool_use");
  const latest = tools.at(-1);
  return (
    <details className="thread-activity-item">
      <summary>
        <span className="thread-activity-row">
          <b>{worker.agent}</b><Badge className={`${badge}`}>{status}</Badge>
        </span>
        {worker.start?.payload.intent && <span className="thread-worker-intent">{worker.start.payload.intent}</span>}
        <span className="muted small">
          {tools.length} {tools.length === 1 ? "tool call" : "tool calls"}
          {latest && <> · <code>{shortName(latest.payload.name)}</code></>}
        </span>
      </summary>
      <div className="thread-activity-detail">
        {worker.start?.payload.profile && <div className="muted small">{worker.start.payload.profile}</div>}
        {end && (
          <div className="muted small">
            {end.turns ?? 0} turns · {Math.round(end.seconds ?? 0)}s
            {end.claims?.length > 0 && <> · Claims {end.claims.join(", ")}</>}
          </div>
        )}
        {end?.error && <div className="err small">{end.error}</div>}
        <Events evs={worker.events} live={live} liveAgent={worker.agent} results={results} />
      </div>
    </details>
  );
}

function ThreadActivity({
  runs, busy, live, results,
}: {
  runs: RunActivity[];
  busy: boolean;
  live: Record<string, string>;
  results: Map<string, DeckEvent>;
}) {
  const pack = usePack();
  const [runId, setRunId] = useState<string | null>(null);
  const latest = runs[0];
  const run = runs.find((item) => item.id === runId) ?? latest;
  const active = !!run && run === latest && busy && !run.ended;
  const workers = Array.from(run?.workers.values() ?? []).filter((worker) => worker.start);
  const activeWorkers = active ? workers.filter((worker) => !worker.end).length : 0;
  const coverage = run?.coverage ?? [];
  const followUps = coverage.filter((entry) => entry.outcome === "needs_follow_up").length;

  return (
    <aside className="thread-activity" aria-label="Thread activity">
      {runs.length > 1 ? (
        <label className="field thread-activity-scope">
          <span>Activity for</span>
          <NativeSelect value={run.id} onChange={(event) => setRunId(event.target.value === latest.id ? null : event.target.value)}>
            {runs.map((item, index) => (
              <option key={item.id} value={item.id}>
                {index === 0 ? (busy && !item.ended ? "Current run" : "Latest run")
                  : item.createdAt ? new Date(item.createdAt).toLocaleString() : "Earlier run"}
                {item.title && ` · ${item.title}`}
              </option>
            ))}
          </NativeSelect>
        </label>
      ) : <div className="muted small">{active ? "Current run" : run ? "Latest run" : "Thread activity"}</div>}
      <section className="thread-activity-module" aria-labelledby="thread-workers-title">
        <header>
          <h2 id="thread-workers-title">Workers</h2>
          <span className="muted small">{workers.length ? `${activeWorkers} active · ${workers.length} total` : "0 workers"}</span>
        </header>
        <div className="thread-activity-list" key={run?.id}>
          {workers.length ? workers.map((worker) => (
            <WorkerActivity key={worker.agent} worker={worker} results={results}
              running={active} live={active ? live[worker.agent] : undefined} />
          )) : <p className="thread-activity-empty muted small">No workers recorded for this run.</p>}
        </div>
      </section>
      <section className="thread-activity-module" aria-labelledby="thread-coverage-title">
        <header>
          <h2 id="thread-coverage-title">Coverage ledger</h2>
          <span className="muted small">
            {coverage.length} {coverage.length === 1 ? "entry" : "entries"}
            {followUps > 0 && ` · ${followUps} to follow up`}
          </span>
        </header>
        <div className="thread-activity-list" key={run?.id}>
          {coverage.length ? [...coverage].reverse().map((entry) => (
            <details className="thread-activity-item" key={entry.id}>
              <summary>
                <span className="thread-activity-row">
                  <b>{entry.surface}</b>
                  <Badge className={`${entry.outcome === "needs_follow_up" ? "inferred" : "plain"}`}>
                    {outcomeLabel(pack, entry.outcome)}
                  </Badge>
                </span>
              </summary>
              <div className="thread-activity-detail">
                {entry.note && <div>{entry.note}</div>}
                <div className="muted small">Recorded by {entry.agent || "agent"}</div>
              </div>
            </details>
          )) : <p className="thread-activity-empty muted small">No coverage recorded for this run.</p>}
        </div>
      </section>
    </aside>
  );
}

export function ThreadView({ threadId, running, onChange, onDelete, onNewThread }: Props) {
  const [events, setEvents] = useState<DeckEvent[]>([]);
  const [live, setLive] = useState<Record<string, string>>({});
  const [reasoning, setReasoning] = useState<Record<string, string>>({});
  const [text, setText] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(running);
  const [showRuns, setShowRuns] = useState(() => {
    try { return localStorage.getItem("run-details-open") === "true"; } catch { return false; }
  });
  const [paneWidth, setPaneWidth] = useState(() => {
    try { return Math.max(240, Math.min(560, Number(localStorage.getItem("run-pane-width")) || 320)); }
    catch { return 320; }
  });
  const shell = useRef<HTMLDivElement>(null);
  const [shellWidth, setShellWidth] = useState(0);
  useEffect(() => {
    const node = shell.current;
    if (!node) return;
    const observer = new ResizeObserver(([entry]) => setShellWidth(Math.floor(entry.contentRect.width)));
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  const paneMax = Math.max(240, Math.min(560, shellWidth - 390));
  const paneSize = Math.min(paneWidth, paneMax);
  const resizePane = (width: number) => setPaneWidth(Math.max(240, Math.min(paneMax, Math.round(width))));
  useEffect(() => {
    try { localStorage.setItem("run-pane-width", String(paneWidth)); } catch { /* Storage unavailable. */ }
  }, [paneWidth]);
  useEffect(() => {
    try { localStorage.setItem("run-details-open", String(showRuns)); } catch { /* Storage unavailable. */ }
  }, [showRuns]);
  const [focus, setFocus] = useState<Focus>("Conversation");
  const bottom = useRef<HTMLDivElement>(null);
  const follow = useRef(true);

  useEffect(() => setBusy(running), [running]);

  useEffect(() => {
    let closed = false;
    api.events(threadId).then((history) => {
      if (closed) return;
      setEvents((incoming) => {
        const ids = new Set(history.map((e) => e.id));
        return [...history, ...incoming.filter((e) => !ids.has(e.id))];
      });
    }).catch((e) => { if (!closed) setErr(String(e)); });
    const es = new EventSource(`/api/threads/${threadId}/stream`);
    es.onmessage = (m) => {
      const ev: DeckEvent = JSON.parse(m.data);
      if (ev.kind === "delta") {
        setLive((l) => ({ ...l, [ev.agent]: (l[ev.agent] ?? "") + ev.payload.text }));
        return;
      }
      if (ev.kind === "thinking_delta") {
        setReasoning((r) => ({ ...r, [ev.agent]: (r[ev.agent] ?? "") + ev.payload.text }));
        return;
      }
      if (ev.kind === "thinking" || ev.kind === "worker_end" || ev.kind === "run_end") {
        setReasoning((r) => ({ ...r, [ev.agent]: "" }));
      }
      if (ev.kind === "usage") return;
      if (ev.kind === "text" || ev.kind === "tool_use" || ev.kind === "run_end") {
        setLive((l) => ({ ...l, [ev.agent]: "" }));
      }
      if (ev.kind === "run_start") setBusy(true);
      if (ev.kind === "run_end") {
        setBusy(false);
        onChange();
      }
      setEvents((evs) => (evs.some((e) => e.id === ev.id) ? evs : [...evs, ev]));
    };
    return () => {
      closed = true;
      es.close();
    };
  }, [threadId]);

  useEffect(() => {
    if (follow.current) bottom.current?.scrollIntoView({ block: "end" });
  }, [events, live, reasoning]);

  const runs = useMemo(() => showRuns ? buildActivity(events) : [], [events, showRuns]);
  const items = useMemo(() => build(events), [events]);
  const visible = useMemo(() => {
    if (focus === "All activity") return items;
    const kinds = focusKinds[focus];
    const filtered: Item[] = [];
    for (const item of items) {
      if (item.type === "event") {
        if (kinds.has(item.ev.kind)) filtered.push(item);
      } else {
        const matches = item.items.filter((e) => kinds.has(e.kind));
        if (matches.length || (focus === "Conversation" && !item.end && !showRuns)) {
          filtered.push({ ...item, items: matches });
        }
      }
    }
    return filtered;
  }, [items, focus, showRuns]);
  const results = useMemo(() => {
    const m = new Map<string, DeckEvent>();
    for (const e of events) if (e.kind === "tool_result") m.set(callKey(e), e);
    return m;
  }, [events]);

  // The readouts: what this thread has cost, which case is current, how
  // much machinery has run. Visible while it runs and after.
  const readouts = useMemo(() => {
    let cost = 0;
    let calls = 0;
    let workers = 0;
    let plans = 0;
    let lastObjective = "";
    let lastRunEnd: any = null;
    let activity = "Waiting for the first update";
    for (const e of events) {
      const p = e.payload ?? {};
      if (e.kind === "call") {
        cost += p.cost_usd ?? 0;
        calls++;
      }
      if (e.kind === "worker_start") workers++;
      if (e.kind === "plan" || e.kind === "planner_round") plans++;
      if ((e.kind === "case" || e.kind === "objective") && p.title) lastObjective = p.title;
      if (e.kind === "run_start") activity = "Waiting for the first update";
      if (e.kind === "worker_start") activity = `${e.agent} started`;
      if (e.kind === "tool_use" && p.name) activity = `Using ${shortName(p.name)}`;
      if (e.kind === "tool_result") activity = "Tool result received";
      if (e.kind === "run_end") lastRunEnd = p;
    }
    return { cost, calls, workers, plans, lastObjective, lastRunEnd, activity };
  }, [events]);

  const send = async () => {
    if (busy || !text.trim()) return;
    setErr("");
    try {
      await api.send(threadId, text);
      setText("");
      setBusy(true);
      onChange();
    } catch (e) {
      setErr(String(e));
    }
  };

  const status = busy ? "Running" : readouts.lastRunEnd?.reason === "completed" ? "Completed"
    : readouts.lastRunEnd ? `Ended: ${readouts.lastRunEnd.reason}` : "Idle";

  return (
    <>
      <div className="transcript-toolbar">
        <ToggleGroup className="focus-bar" aria-label="Transcript filter" value={[focus]} size="sm" spacing={1}
          onValueChange={([value]) => {
            const next = transcriptFilters.find(mode => mode === value);
            if (next) setFocus(next);
          }}>
          {transcriptFilters.map(mode =>
            <ToggleGroupItem key={mode} value={mode}>{mode}</ToggleGroupItem>
          )}
        </ToggleGroup>
        <div className="run-controls">
        <Badge className={`${busy ? "worker" : status === "Completed" ? "proven" : "plain"}`} role="status">{status}</Badge>
        <Button variant="outline" size="sm" aria-expanded={showRuns} onClick={() => setShowRuns(!showRuns)}>Run details</Button>
        <Button variant="outline" size="sm" aria-label="Start a new investigation thread" onClick={onNewThread}>New thread</Button>
        </div>
      </div>
      {showRuns && <div className="run-strip">
        {readouts.lastObjective && <span className="case-readout">{readouts.lastObjective}</span>}
        {readouts.workers > 0 && <span className="muted">{readouts.workers} worker{readouts.workers === 1 ? "" : "s"}</span>}
        {readouts.plans > 0 && <span className="muted">{readouts.plans} planning rounds</span>}
        <span className="muted">{readouts.calls} {readouts.calls === 1 ? "call" : "calls"}</span>
        <b>{fmtCost(readouts.cost)}</b>
      </div>}
      <div className="thread-shell" ref={shell}>
        <div className={showRuns ? "thread-layout" : "thread-column"} style={{height: "100%", "--run-pane-width": paneSize + "px"} as CSSProperties}>
          <div className="thread-column" style={{flex: 1}}>
      <div
        className="view"
        onScroll={(e) => {
          const el = e.currentTarget;
          follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
        }}
      >
        <div className="timeline">
          {items.length === 0 && !busy && (
            <div className="empty">
              Ask a question about the project to start this thread.
            </div>
          )}
          {items.length > 0 && visible.length === 0 && !(focus === "Conversation" && (live.lead || reasoning.lead)) &&
            <div className="empty">No {focus === "Evidence" ? "evidence" : "conversation"} recorded in this thread yet.</div>}
          {visible.map((it) =>
            it.type === "event" ? (
              <Events key={it.ev.id} evs={[it.ev]} results={results} />
            ) : (
              <details key={it.start.id} className="worker-group" open={!it.end || focus === "Evidence"}>
                <summary>
                  <Badge className="worker">{it.agent}</Badge> <span>{it.start.payload.intent}</span>{" "}
                  {it.end ? (
                    <span className="muted small">
                      · {it.end.payload.reason} · {it.end.payload.turns} turns · claims{" "}
                      {(it.end.payload.claims ?? []).join(", ") || "none"}
                    </span>
                  ) : (
                    <span className="dot" style={{ display: "inline-block" }} />
                  )}
                </summary>
                <Events evs={it.items} live={!it.end && focus !== "Evidence" ? live[it.agent] : undefined}
                  reasoning={!it.end && focus !== "Evidence" ? reasoning[it.agent] : undefined} liveAgent={it.agent} results={results} />
              </details>
            ),
          )}
          {focus !== "Evidence" && <Events evs={[]} live={live.lead} reasoning={reasoning.lead} results={results} />}
          {busy && <div className="thread-progress" role="status">
            <span className="dot" aria-hidden="true" />
            {Object.values(live).some(Boolean) ? "Writing a response" : readouts.activity}
          </div>}
          <div ref={bottom} />
        </div>
      </div>
      <div className="composer thread-composer">
        <Textarea
          value={text}
          aria-label="Thread message"
          placeholder="Message the thread"
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) send();
          }}
        />
        <div className="row">
          <Button disabled={busy || !text.trim()} onClick={send}>
            Send
          </Button>
          {busy && (
            <Button variant="destructive" onClick={() => api.stop(threadId)}>
              Stop
            </Button>
          )}
          {err && <span className="err small" role="alert">{err}</span>}
          <details className="message-options">
            <summary aria-label="Thread options">Options</summary>
            <ConfirmAction title="Delete this thread?" description="This removes the thread and its event log. Claims stay in Knowledge."
              action="Delete thread" onConfirm={onDelete} />
          </details>
        </div>
      </div>
          </div>
          {showRuns && <>
            <div role="separator" aria-label="Run details width" aria-orientation="vertical" tabIndex={0}
              aria-valuemin={240} aria-valuemax={paneMax} aria-valuenow={paneSize} className="pane-divider"
              onPointerDown={(e) => { if (e.button === 0) { e.currentTarget.setPointerCapture(e.pointerId); e.preventDefault(); } }}
              onPointerMove={(e) => {
                if (e.currentTarget.hasPointerCapture(e.pointerId) && shell.current)
                  resizePane(shell.current.getBoundingClientRect().right - e.clientX);
              }}
              onKeyDown={(e) => {
                const sizes: Record<string, number> = { ArrowLeft: paneSize + 24, ArrowRight: paneSize - 24, Home: 240, End: paneMax };
                if (e.key in sizes) { e.preventDefault(); resizePane(sizes[e.key]); }
              }} />
            <ThreadActivity runs={runs} busy={busy} live={live} results={results} />
          </>}
        </div>
      </div>
    </>
  );
}
