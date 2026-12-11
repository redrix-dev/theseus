import { Button } from "@/components/ui/button";
import { useLayoutEffect, useRef, useState } from "react";
import type { Artifact, Claim, Question } from "../api";
import { EvidenceSource } from "./EvidenceSource";
import "./proof-trace.css";

type Node = {
  key: string;
  label: string;
  caption?: string;
  text?: string;
  claimIds?: number[];
  blocked?: boolean;
};
type Edge = { from: string; to: string };

const stages = { evidence: "Evidence checks", recorded_steps: "Recorded step checks", review: "Reviewer decision" };
const refusalDate = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function ProofTrace({ question, cited, claims, artifacts, openCitation }: {
  question: Question;
  cited: number[];
  claims: Map<number, Claim>;
  artifacts: Map<number, Artifact>;
  openCitation: (id: number) => void;
}) {
  const [showRefusal, setShowRefusal] = useState(false);
  const refusal = question.refusal_trace;
  const isRefusal = !!refusal && (showRefusal || !cited.length);
  const [selected, setSelected] = useState("");
  const [opened, setOpened] = useState(false);
  const canvas = useRef<HTMLDivElement>(null);
  const [lines, setLines] = useState<{ key: string; path: string; active: boolean }[]>([]);
  const claimIds = [...new Set(isRefusal ? refusal.claim_ids : cited)];
  const root: Node = isRefusal
    ? { key: "attempt", label: "Refused attempt", caption: stages[refusal.stage], blocked: true }
    : { key: "answer", label: question.answer ? "Recorded answer" : "Earlier proof", caption: `Question #${question.id}` };
  const claimNodes = claimIds.map<Node>(id => ({
    key: `claim-${id}`, label: `Claim #${id}`, caption: claims.get(id)?.claim || "Claim unavailable", claimIds: [id],
  }));
  const edges: Edge[] = claimNodes.map(node => ({ from: root.key, to: node.key }));
  const destinations = new Map<string, Node>();

  if (isRefusal) {
    for (const [index, issue] of refusal.issues.entries()) {
      const key = `issue-${index}`;
      destinations.set(key, {
        key, label: issue.conflict_id ? `Conflict #${issue.conflict_id}` : stages[refusal.stage],
        caption: issue.claim_id ? `Claim #${issue.claim_id}` : stages[refusal.stage],
        text: issue.message, blocked: true, claimIds: issue.claim_id ? [issue.claim_id] : undefined,
      });
      if (issue.claim_id && claimIds.includes(issue.claim_id)) edges.push({ from: `claim-${issue.claim_id}`, to: key });
    }
  } else {
    const proofByClaim = new Map(question.proof_evidence?.map(record => [record.claim_id, record]));
    for (const id of claimIds) {
      const record = proofByClaim.get(id);
      const sourceId = record?.kind === "artifact" ? record.artifact_id : record?.receipt_id;
      const key = sourceId ? `${record?.kind}-${sourceId}` : `unavailable-${id}`;
      let node = destinations.get(key);
      if (!node) {
        const artifact = record?.artifact_id && artifacts.get(record.artifact_id);
        node = {
          key,
          label: sourceId ? `${record?.kind === "artifact" ? "Artifact" : "Recorded output"} #${sourceId}` : "Source unavailable",
          caption: artifact ? artifact.name : record?.kind === "artifact" && sourceId ? "Artifact unavailable" : undefined,
          claimIds: [],
        };
        destinations.set(key, node);
      }
      node.claimIds?.push(id);
      edges.push({ from: `claim-${id}`, to: key });
    }
  }

  const allNodes = [root, ...claimNodes, ...destinations.values()];
  const activeNode = allNodes.find(node => node.key === selected);
  const activeClaim = (isRefusal || activeNode?.key.startsWith("claim-")) && activeNode?.claimIds?.length
    ? claims.get(activeNode.claimIds[0])
    : undefined;

  useLayoutEffect(() => {
    const region = canvas.current;
    if (!region || !opened) return;
    function measure() {
      if (!region) return;
      const bounds = region.getBoundingClientRect();
      const nodes = new Map(Array.from(region.querySelectorAll<HTMLElement>("[data-trace-node]"),
        node => [node.dataset.traceNode, node.getBoundingClientRect()]));
      setLines(edges.flatMap(edge => {
        const from = nodes.get(edge.from);
        const to = nodes.get(edge.to);
        if (!from || !to || from.right >= to.left) return [];
        const x1 = from.right - bounds.left;
        const x2 = to.left - bounds.left;
        const y1 = from.top + from.height / 2 - bounds.top;
        const y2 = to.top + to.height / 2 - bounds.top;
        const middle = (x1 + x2) / 2;
        return [{ key: `${edge.from}/${edge.to}`, path: `M ${x1} ${y1} H ${middle} V ${y2} H ${x2}`,
          active: !selected || edge.from === selected || edge.to === selected }];
      }));
    }
    const observer = new ResizeObserver(measure);
    observer.observe(region);
    region.querySelectorAll("[data-trace-node]").forEach(node => observer.observe(node));
    measure();
    return () => observer.disconnect();
  // The graph layout only changes when the records, selected node, or open state change.
  }, [question, claims, artifacts, selected, isRefusal, opened]);

  if (!cited.length && !refusal) return null;

  function renderNode(node: Node) {
    const linkedClaims = node.claimIds ?? [];
    return <Button variant="plain" key={node.key} type="button" className="proof-node" data-trace-node={node.key}
      data-blocked={node.blocked || undefined} aria-pressed={selected === node.key}
      onClick={() => setSelected(selected === node.key ? "" : node.key)}>
      <strong>{node.label}</strong>
      {node.caption && <span>{node.caption}</span>}
      {!node.key.startsWith("claim-") && linkedClaims.length > 0 && <span>
        {linkedClaims.length > 1 ? "Shared by claims" : "Cited by claim"} {linkedClaims.map(id => `#${id}`).join(", ")}
      </span>}
    </Button>;
  }

  return <details className="knowledge-disclosure proof-trace" onToggle={event => setOpened(event.currentTarget.open)}>
    <summary><span className="knowledge-chevron" aria-hidden="true" /><strong>Proof trace</strong></summary>
    {opened && <>
      {cited.length > 0 && refusal && <div className="proof-trace-modes" role="group" aria-label="Displayed proof attempt">
        <Button variant="outline" size="sm" type="button" aria-pressed={!isRefusal}
          onClick={() => { setShowRefusal(false); setSelected(""); }}>Recorded proof</Button>
        <Button variant="outline" size="sm" type="button" aria-pressed={isRefusal}
          onClick={() => { setShowRefusal(true); setSelected(""); }}>Last refused attempt</Button>
      </div>}
      {isRefusal && <p className="small muted proof-trace-time">Refusal recorded {refusalDate.format(refusal.recorded_at)}</p>}
      <div className="proof-trace-frame">
        <div ref={canvas} className="proof-trace-canvas">
          <svg className="proof-trace-edges" aria-hidden="true">
            {lines.map(line => <path key={line.key} d={line.path} data-highlighted={line.active} />)}
          </svg>
          <div className="proof-trace-stage"><h4>Proof</h4>{renderNode(root)}</div>
          <div className="proof-trace-stage"><h4>{isRefusal ? "Submitted claims" : "Cited claims"}</h4>{claimNodes.map(renderNode)}</div>
          <div className="proof-trace-stage"><h4>{isRefusal ? "Refusal reasons" : "Sources at proof time"}</h4>
            {[...destinations.values()].map(renderNode)}
          </div>
        </div>
        {activeNode && <div className="proof-trace-detail" aria-live="polite">
          <h4>{activeNode.label}</h4>
          {(activeNode.text || activeNode.key === "answer" && question.answer) && <p>{activeNode.text || question.answer}</p>}
          {activeNode.key === "attempt" && isRefusal && <p>{stages[refusal.stage]} stopped this attempt.</p>}
          {activeNode.key === "answer" && !question.answer && <p>No answer text was recorded for this proof.</p>}
          {activeNode.key.startsWith("claim-") && activeNode.caption && <p>{activeNode.caption}</p>}
          {!!activeClaim?.derived_from?.length && (
            <p className="small muted">Derived from {activeClaim.derived_from.map(id => `claim #${id}`).join(", ")}</p>
          )}
          {isRefusal && activeClaim?.evidence && <div className="proof-trace-quote">
            <h4>Submitted quote · Claim #{activeClaim.id}</h4>
            <pre className="knowledge-quote">{activeClaim.evidence}</pre>
            <EvidenceSource fact={activeClaim} receiptId={activeClaim.receipt_id} />
          </div>}
          {!isRefusal && !!activeNode.claimIds?.length && <div className="knowledge-links">
            {activeNode.claimIds.map(id => <Button variant="outline" size="sm" key={id} type="button"
              onClick={() => openCitation(id)}>Open citation #{id}</Button>)}
          </div>}
        </div>}
      </div>
    </>}
  </details>;
}
