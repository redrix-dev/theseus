import { Button } from "@/components/ui/button";
import { useState } from "react";
import { api, DeckEvent, Claim } from "../api";

type Source = { event: DeckEvent; before: string; quote: string; after: string; callId?: number };

function matchingSources(events: DeckEvent[], fact: Claim, receiptId?: number): Source[] {
  const words = fact.evidence.trim().split(/\s+/);
  const escape = (word: string) => word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(words.map(escape).join("\\s+"));
  const calls = new Map<string, number>();
  const matches: Source[] = [];
  for (const event of events) {
    if (event.created_at > fact.created_at) continue;
    const key = JSON.stringify([event.run_id, event.agent]);
    if (event.kind === "call") calls.set(key, event.payload?.id);
    const text = event.payload?.text;
    if (event.kind !== "tool_result" || typeof text !== "string" || (receiptId && event.id !== receiptId)) continue;
    const match = pattern.exec(text);
    if (match) matches.push({ event, callId: calls.get(key), before: text.slice(0, match.index),
      quote: match[0], after: text.slice(match.index + match[0].length) });
  }
  return matches;
}

function SourceRecord({ source }: { source: Source }) {
  const [request, setRequest] = useState("");
  const [pending, setPending] = useState(false);
  async function inspectRequest() {
    if (!source.callId) return;
    setPending(true);
    try {
      const { call } = await api.call(source.callId);
      const blocks = call.response?.message?.content;
      const linked = Array.isArray(blocks) && blocks.some(block =>
        block.type === "tool_use" && block.id && block.id === source.event.payload.id);
      setRequest(linked ? JSON.stringify(call.request, null, 2) : "This result has no confirmed request link.");
    } catch (e) { setRequest(String(e)); }
    finally { setPending(false); }
  }
  return <div className="source-record">
    <small>Recorded output · {source.event.agent} · Event {source.event.id}</small>
    {source.before && <details><summary>Preceding output</summary><pre>{source.before}</pre></details>}
    <pre><mark>{source.quote}</mark></pre>
    {source.after && <details><summary>Following output</summary><pre>{source.after}</pre></details>}
    {source.callId && source.event.payload.id && <Button variant="outline" size="sm" disabled={pending}
      onClick={request ? () => setRequest("") : inspectRequest}>{request ? "Close request" : pending ? "Loading…" : "Inspect model request"}</Button>}
    {request && <pre>{request}</pre>}
  </div>;
}

export function EvidenceSource({ fact, receiptId }: { fact: Claim; receiptId?: number }) {
  const [sources, setSources] = useState<Source[] | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  if (!fact.evidence.trim() || !fact.thread_id) return null;
  async function inspect() {
    if (sources) { setSources(null); return; }
    setPending(true);
    setError("");
    try { setSources(matchingSources(await api.events(fact.thread_id) ?? [], fact, receiptId)); }
    catch (e) { setError(String(e)); }
    finally { setPending(false); }
  }
  return <div className="evidence-source"><Button variant="outline" size="sm" onClick={inspect} disabled={pending}
    aria-expanded={sources !== null}>{pending ? "Loading source…" : sources ? "Close source" : "Inspect source"}</Button>
    {error && <p role="status" className="err">{error}</p>}
    {sources?.length === 0 && <p>{receiptId
      ? `Recorded output #${receiptId} is unavailable or no longer matches this quote.`
      : "No matching output found before this claim was recorded."}</p>}
    {sources?.map(source => <SourceRecord key={source.event.id} source={source} />)}
  </div>;
}
