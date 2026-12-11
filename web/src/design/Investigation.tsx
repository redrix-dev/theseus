import { CSSProperties, FormEvent, PointerEvent as ReactPointerEvent, useLayoutEffect, useRef, useState } from "react";
import { PathfinderMark } from "../BrandMark";
import "./investigation.css";

type View = "Threads" | "Knowledge" | "Requests";
type RecordView = "matched" | "unmatched" | "request" | "failed";
const views: View[] = ["Threads", "Knowledge", "Requests"];
const index: Record<Exclude<View, "Threads">, ReadonlyArray<readonly [RecordView, string]>> = {
  Knowledge: [["matched", "Claim 42 · May counts populated quantities · Quote matched"],
    ["unmatched", "Claim 43 · Reason for policy change · Unverified"]],
  Requests: [["request", "Call 17 · Worker · Completed"], ["failed", "Call 18 · Worker · Timeout"]],
};
const history = [
  ["09:12", "Operator", "Compare the catalog totals in the April and May exports. Explain any difference with a source I can check."],
  ["09:13", "Planner", "I’ll compare the source row counts, then check how blank values are handled in each export."],
  ["09:14", "Worker", "The headers are identical. I’ll compare all rows before applying the quantity filter."],
  ["09:15", "Worker", "Both exports have 2,418 rows. April includes rows with blank quantities in its displayed item count."],
  ["09:16", "Lead", "The raw row counts agree. I’m checking which count the May summary displays."],
  ["09:17", "Worker", "The May report uses the non-empty quantity count. I recorded the report summary and its counting rule."],
  ["09:18", "Reviewer", "The reported count is supported by the summary. The explanation for why the rule changed still needs a source."],
];

export function Investigation() {
  const [view, setView] = useState<View>("Threads");
  const [record, setRecord] = useState<RecordView | null>(null);
  const [draft, setDraft] = useState("");
  const [messages, setMessages] = useState<string[]>([]);
  const [query, setQuery] = useState("");
  const results = view === "Threads" ? [] : index[view].filter(([, label]) =>
    label.toLowerCase().includes(query.trim().toLowerCase()));
  const [atLatest, setAtLatest] = useState(true);
  const [width, setWidth] = useState(() => {
    try { return Math.max(300, Math.min(560, Number(localStorage.getItem("investigation-inspector")) || 380)); }
    catch { return 380; }
  });
  const stage = useRef<HTMLDivElement>(null);
  const conversation = useRef<HTMLDivElement>(null);
  const editor = useRef<HTMLTextAreaElement>(null);
  const composer = useRef<HTMLFormElement>(null);
  const fromClaim = useRef(false);
  const claimRequest = useRef<HTMLButtonElement>(null);
  const openedFrom = useRef<HTMLElement | null>(null);
  const closeButton = useRef<HTMLButtonElement>(null);
  const stopDrag = useRef<(() => void) | null>(null);
  const [dragging, setDragging] = useState(false);

  function resize(next: number) {
    const max = Math.min(560, (stage.current?.clientWidth ?? 1000) - 440);
    setWidth(Math.max(300, Math.min(max, next)));
  }

  function startDrag(event: ReactPointerEvent<HTMLDivElement>) {
    if (event.button !== 0) return;
    stopDrag.current?.();
    const pointer = event.pointerId;
    const origin = event.clientX;
    const startWidth = event.currentTarget.nextElementSibling?.getBoundingClientRect().width ?? width;
    const move = (next: PointerEvent) => {
      if (next.pointerId === pointer) resize(startWidth + origin - next.clientX);
    };
    const end = (next: PointerEvent) => {
      if (next.pointerId === pointer) cleanup();
    };
    function cleanup() {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", end);
      window.removeEventListener("pointercancel", end);
      window.removeEventListener("blur", cleanup);
      stopDrag.current = null;
      setDragging(false);
    }
    stopDrag.current = cleanup;
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", end);
    window.addEventListener("pointercancel", end);
    window.addEventListener("blur", cleanup);
    setDragging(true);
  }
  useLayoutEffect(() => () => stopDrag.current?.(), []);

  function open(next: RecordView, trigger: HTMLElement) {
    fromClaim.current = false;
    openedFrom.current = trigger;
    setRecord(next);
    requestAnimationFrame(() => closeButton.current?.focus({ preventScroll: true }));
  }

  function close() {
    stopDrag.current?.();
    setRecord(null);
    requestAnimationFrame(() => openedFrom.current?.focus({ preventScroll: true }));
  }

  function latest() {
    const list = conversation.current;
    if (list) list.scrollTop = list.scrollHeight;
  }

  useLayoutEffect(() => {
    try { localStorage.setItem("investigation-inspector", String(width)); } catch { /* Storage unavailable. */ }
  }, [width]);

  useLayoutEffect(() => {
    const input = editor.current;
    if (!input) return;
    const fit = () => {
      input.style.height = "auto";
      input.style.height = Math.min(input.scrollHeight + 2, 148) + "px";
    };
    fit();
    let lastWidth = input.clientWidth;
    const observer = new ResizeObserver(() => {
      if (input.clientWidth !== lastWidth) {
        lastWidth = input.clientWidth;
        fit();
      }
    });
    observer.observe(input);
    return () => observer.disconnect();
  }, [draft, view]);

  useLayoutEffect(() => {
    const form = composer.current;
    const list = conversation.current;
    if (!form || !list) return;
    const observer = new ResizeObserver(() => {
      form.parentElement?.style.setProperty("--iv-composer-height", (form.offsetHeight + 10) + "px");
      if (list.clientHeight) setAtLatest(list.scrollHeight - list.scrollTop - list.clientHeight < 24);
    });
    observer.observe(form);
    observer.observe(list);
    return () => observer.disconnect();
  }, []);

  useLayoutEffect(() => {
    if (messages.length) latest();
  }, [messages.length]);

  function send(event: FormEvent) {
    event.preventDefault();
    if (!draft.trim()) return;
    setMessages([...messages, draft.trim()]);
    setDraft("");
    editor.current?.focus();
  }

  return <div className="iv-app">
    <aside className="iv-sidebar" aria-label="Project navigation">
      <div className="iv-brand"><PathfinderMark /> THESEUS</div>
      <div className="iv-project"><small>Sample project</small><strong>Catalog reconciliation</strong></div>
      <nav aria-label="Project">{views.map(item =>
        <button key={item} aria-current={view === item ? "page" : undefined} onClick={() => {
          setView(item); setRecord(null); setQuery("");
        }}>{item}</button>)}</nav>
      <a href="/design.html">Design Lab</a>
    </aside>
    <main className="iv-main">
      <header className="iv-header"><span>Catalog reconciliation</span><span> / </span>{view}</header>
      <div className="iv-title">
        <h1>{view === "Threads" ? "Why did the catalog count change?" : view}</h1>
        <p>{view === "Threads" ? "Catalog export comparison · Run complete" : "Catalog export comparison"}</p>
      </div>
      <div className={`iv-stage${record ? " has-record" : ""}${dragging ? " is-dragging" : ""}`} ref={stage}
        style={{ "--iv-inspector": `${width}px` } as CSSProperties}
        onKeyDown={event => { if (record && event.key === "Escape") close(); }}>
        <section className="iv-thread" hidden={view !== "Threads"} aria-label="Thread">
          <div className="iv-scroll iv-conversation" ref={conversation} tabIndex={0} aria-label="Transcript"
            onScroll={event => { const el = event.currentTarget; setAtLatest(el.scrollHeight - el.scrollTop - el.clientHeight < 24); }}>
            <div className="iv-reading">
              {history.map(([time, author, body]) => <article key={time}>
                <header><strong>{author}</strong><time>{time}</time></header><p>{body}</p>
              </article>)}
              <article>
                <header><strong>Lead</strong><time>09:20</time></header>
                <p>May reports <strong>2,391 items</strong> because it counts populated quantities. Both exports contain 2,418 rows.</p>
                <div className="iv-links"><button className="iv-link" onClick={event => open("matched", event.currentTarget)}>Claim 42 · Quote matched</button>
                <button className="iv-link" onClick={event => open("unmatched", event.currentTarget)}>Claim 43 · Unverified</button></div>
              </article>
              <article><header><strong>Worker</strong><time>09:21</time></header>
                <button className="iv-link iv-error" onClick={event => open("failed", event.currentTarget)}>Model call 18 failed · Inspect request</button>
              </article>
              {messages.map((message, index) => <article key={index}><header><strong>Operator</strong></header><p>{message}</p></article>)}
            </div>
          </div>
          {!atLatest && <button className="iv-jump" onClick={latest}>Jump to latest ↓</button>}
          <form className="iv-composer" ref={composer} onSubmit={send}>
            <label htmlFor="iv-draft">Follow-up message</label>
            <div className="iv-editor"><textarea id="iv-draft" ref={editor} rows={1} placeholder="Ask a follow-up…" value={draft}
              onChange={event => setDraft(event.target.value)} onKeyDown={event => {
                if (!event.nativeEvent.isComposing && (event.metaKey || event.ctrlKey) && event.key === "Enter") {
                  event.preventDefault(); event.currentTarget.form?.requestSubmit();
                }
              }} />
              <button className="iv-primary" type="submit" disabled={!draft.trim()}>Send</button></div>
            <small>⌘ / Ctrl + Enter to send · Messages stay in this sample</small>
          </form>
        </section>
        {view !== "Threads" && <section className="iv-scroll iv-index" aria-label={view}>
          <label htmlFor="iv-query">Filter {view === "Knowledge" ? "claims" : "requests"}</label>
          <input id="iv-query" type="search" value={query} onChange={event => setQuery(event.target.value)} placeholder={view === "Knowledge" ? "Search by claim or status" : "Search by call or outcome"} />
          {results.map(([id, label]) =>
            <button key={id} className="iv-row" onClick={event => open(id, event.currentTarget)}>{label}<span aria-hidden="true">›</span></button>)}
          {!results.length && <p role="status">No records match this filter.</p>}
          {query.trim() && <div className="iv-filter-end"><button className="iv-link" onClick={() => setQuery("")}>Clear filter</button></div>}
        </section>}
        {record && <>
          <div className="iv-divider" role="separator" tabIndex={0} aria-label="Inspector width" aria-controls="iv-inspector"
            aria-orientation="vertical" aria-valuemin={300} aria-valuemax={560} aria-valuenow={width}
            onKeyDown={event => {
              if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
              event.preventDefault();
              resize(event.key === "Home" ? 300 : event.key === "End" ? 560 : width + (event.key === "ArrowLeft" ? 24 : -24));
            }}
            onPointerDown={startDrag}
            onDoubleClick={() => resize(380)} />
          <aside className="iv-inspector" id="iv-inspector" aria-label="Record inspector">
            <header><h2>{record === "matched" ? "Claim 42" : record === "unmatched" ? "Claim 43" : record === "failed" ? "Call 18" : "Call 17"}</h2>
              <button className="iv-close" ref={closeButton} onClick={close} aria-label="Close inspector">×</button></header>
            <div className="iv-scroll iv-detail" key={record} tabIndex={0} aria-label="Record details">
              {record === "matched" && <>
                <p className="iv-status">Observed · Quote matched</p><p>May counts rows with populated quantities.</p>
                <h3>Recorded tool output</h3><pre>rows: 2418{"\n"}<mark>populated_quantity: 2391</mark>{"\n"}empty_quantity: 27</pre>
                <button className="iv-link" ref={claimRequest} onClick={() => {
                  fromClaim.current = true;
                  setRecord("request");
                  closeButton.current?.focus({ preventScroll: true });
                }}>Inspect originating request →</button>
              </>}
              {record === "unmatched" && <>
                <p className="iv-status">Inferred · Unverified</p><p>The export rule may have changed during report maintenance.</p>
                <h3>Evidence</h3><p>No matching tool output was recorded for this explanation.</p>
              </>}
              {(record === "request" || record === "failed") && <>
                <p className={record === "failed" ? "iv-status iv-error" : "iv-status"}>Worker · {record === "failed" ? "Timeout after 30 s" : "Completed in 1.2 s"}</p>
                <h3>Recorded request</h3><pre>{JSON.stringify({ task: record === "failed" ? "Summarize the report metadata" : "Read the May report summary", run: "catalog-comparison" }, null, 2)}</pre>
                <h3>{record === "failed" ? "Recorded error" : "Recorded response"}</h3>
                <pre>{record === "failed" ? "The model endpoint did not respond before its deadline." : "May summary recorded with 2,391 populated quantities."}</pre>
                {record === "request" && fromClaim.current && <button className="iv-link" onClick={() => {
                  setRecord("matched");
                  requestAnimationFrame(() => claimRequest.current?.focus({ preventScroll: true }));
                }}>← Back to claim</button>}
              </>}
            </div>
          </aside>
        </>}
      </div>
    </main>
  </div>;
}
