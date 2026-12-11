import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { useEffect, useState } from "react";
import { api, Call, Claim, fmtTokens, Objective, Procedure, Thread } from "../api";
import { EvidenceSource } from "./EvidenceSource";
import { sourceLabel } from "../labels";
import { usePack } from "../pack";
import type { Section } from "./Knowledge";

interface Snapshot {
  knowledge?: Awaited<ReturnType<typeof api.kb>>;
  plans?: Procedure[];
  calls?: Call[];
  reviewError?: boolean;
  usageError?: boolean;
}

type ReviewItem = { key: string; title: string; status: string; attention?: boolean; open: () => void };

function ReviewList({ items }: { items: ReviewItem[] }) {
  return <ul className="overview-review-list">{items.map(item => <li key={item.key}>
    <Button variant="plain" type="button" className="overview-review-link" onClick={item.open}>
      <span><small className={item.attention ? "overview-review-attention" : undefined}>{item.status}</small>
        <strong>{item.title}</strong></span><span className="overview-review-chevron" aria-hidden="true" />
    </Button>
  </li>)}</ul>;
}

export function Overview({ projectId, threads, running, onThread, onNew, onThreads, onKnowledge, onTools, onPlan }: {
  projectId: string;
  threads: Thread[];
  running: string[];
  onThread: (id: string) => void;
  onNew: () => void;
  onThreads: () => void;
  onKnowledge: (section: Section, recordId?: number) => void;
  onTools: () => void;
  onPlan: (id: number) => void;
}) {
  const [data, setData] = useState<Snapshot>({});
  const pack = usePack();
  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function refresh() {
      const [knowledge, plans, calls] = await Promise.allSettled([
        api.kb(projectId), api.procedures(projectId), api.calls(projectId),
      ]);
      if (!active) return;
      setData(previous => ({
        knowledge: knowledge.status === "fulfilled" ? knowledge.value : previous.knowledge,
        plans: plans.status === "fulfilled" ? plans.value ?? [] : previous.plans,
        calls: calls.status === "fulfilled" ? calls.value ?? [] : previous.calls,
        reviewError: knowledge.status === "rejected" || plans.status === "rejected",
        usageError: calls.status === "rejected",
      }));
      timer = setTimeout(refresh, 5000);
    }
    refresh();
    return () => { active = false; clearTimeout(timer); };
  }, [projectId]);

  const questions = data.knowledge?.questions ?? [];
  const claims = data.knowledge?.claims ?? [];
  const openQuestions = questions.filter(question => question.status === "open");
  const objective = (data.knowledge?.objectives ?? []).reduce<Objective | undefined>(
    (latest, item) => !latest || item.created_at > latest.created_at ||
      (item.created_at === latest.created_at && item.id > latest.id) ? item : latest, undefined);
  const calls = (data.calls ?? []).slice(0, 8).reverse();
  const latest = claims.reduce<Claim | undefined>((last, fact) =>
    fact.evidence && (!last || fact.id > last.id) ? fact : last, undefined);
  const reviewItems: ReviewItem[] = [
    ...openQuestions.map(question => {
      const refused = Boolean(question.last_refusal || question.refusal_trace);
      return {
        key: `question-${question.id}`, title: question.text,
        status: refused ? "Proof refused" : "Open question", attention: refused,
        open: () => onKnowledge("Questions", question.id),
      };
    }),
    ...claims.filter(claim => claim.confidence === "observed" && claim.evidence?.trim() && !claim.evidence_verified).map(claim => ({
      key: `claim-${claim.id}`, title: claim.claim, status: "Unverified quote", attention: true,
      open: () => onKnowledge("Claims", claim.id),
    })),
    ...(data.plans ?? []).filter(plan => plan.status === "draft").map(plan => ({
      key: `plan-${plan.id}`, title: plan.title || `Validation plan #${plan.id}`, status: "Draft validation plan",
      open: () => onPlan(plan.id),
    })),
  ];
  const visibleReviewCount = 5;
  const remaining = reviewItems.length - visibleReviewCount;
  const metrics = [
    ["Threads", threads.length, `${threads.filter(t => running.includes(t.id)).length} running`],
    ["Questions", data.knowledge && questions.length, data.knowledge && `${openQuestions.length} open`],
    ["Claims", data.knowledge && claims.length, data.knowledge && `${claims.filter(f => f.evidence_verified).length} with verified quotes`],
    ["Coverage", data.knowledge && (data.knowledge.coverage?.length ?? 0), "Recorded examinations"],
  ] as const;
  return <section className="view overview" aria-label="Project overview">
    <div className="overview-columns">
      <div className="overview-investigation">
        <section>
          <h2>Latest objective</h2>
          {objective ? <p className="overview-objective">{objective.title || `Objective #${objective.id}`}</p>
            : <p className="muted">{data.knowledge ? "No investigation objective recorded yet."
              : data.reviewError ? "Objective data is unavailable." : "Loading objective…"}</p>}
        </section>
        <section aria-labelledby="overview-review-heading">
          <h2 id="overview-review-heading">Needs review</h2>
          {data.reviewError && <p className="err" role="status">Couldn’t refresh all review items.</p>}
          {reviewItems.length > 0 ? <>
            <ReviewList items={reviewItems.slice(0, visibleReviewCount)} />
            {remaining > 0 && <details className="overview-review-more">
              <summary>{remaining} more {remaining === 1 ? "item" : "items"}</summary>
              <ReviewList items={reviewItems.slice(visibleReviewCount)} />
            </details>}
          </> : !data.reviewError && <p className="muted" role="status">{data.knowledge && data.plans
            ? "No open questions, observed claims with unverified quotes, or draft plans."
            : "Loading review items…"}</p>}
        </section>
      </div>
      <div className="overview-activity">
        <section><h2>Recent threads</h2>{threads.slice(0, 5).map(t =>
          <Button variant="plain" className="activity-link" key={t.id} onClick={() => onThread(t.id)}>
            <span>{t.title || "Untitled thread"}</span><small>{running.includes(t.id) ? "Running" : t.kind}</small>
          </Button>)}
          {!threads.length && <>
            <p className="muted">Start a thread to record questions and evidence for this project.</p>
            <div className="row"><Button onClick={onNew}>Start a thread</Button>
              <Button variant="outline" onClick={onTools}>Configure tools</Button></div>
          </>}
        </section>
        <section>
          <h2>Latest evidence</h2>{latest ? <details key={latest.id} className="overview-evidence" open>
            <summary>
              <span>Claim #{latest.id}</span>{" "}
              <Badge className={`${latest.evidence_verified ? "proven" : "inferred"}`}>
                {latest.evidence_verified ? "Quote matched" : "Unverified quote"}
              </Badge>
            </summary>
            <div><section><small>Claim · {latest.confidence}</small><p>{latest.claim}</p></section>
              <section><small>{sourceLabel(pack, latest.source)}</small>
                <pre>{latest.evidence}</pre><EvidenceSource fact={latest} /></section></div>
          </details> : <p className="muted" role="status">{data.knowledge ? "No evidence recorded yet."
            : data.reviewError ? "Evidence data is unavailable." : "Loading evidence…"}</p>}
        </section>
      </div>
    </div>
    <Separator className="overview-divider" />
    <div className="overview-metrics">{metrics.map(([label, value, note]) =>
      <Button variant="plain" key={label} type="button" className="overview-metric"
        onClick={() => label === "Threads" ? onThreads() : onKnowledge(label)}>
        <span>{label} <strong>{value ?? "—"}</strong></span><small>{note}</small>
      </Button>)}</div>
    <section className="overview-usage"><h2>Model usage</h2>
      {data.usageError && <p className="err" role="status">Couldn’t refresh model usage.</p>}
      {calls.length ? <>
        <strong className="usage-total">{fmtTokens(calls.reduce((sum, call) => sum + call.input_tokens, 0))}</strong>
        <small>Input tokens across the latest {calls.length} {calls.length === 1 ? "call" : "calls"}</small>
        {calls.length > 1 && <ul className="usage-calls" aria-label="Input tokens per call">
          {calls.map(call => <li key={call.id}><span>Call #{call.id} · {call.agent}</span><span>{fmtTokens(call.input_tokens)}</span></li>)}
        </ul>}
      </> : !data.usageError && <p className="muted">{data.calls ? "No model calls recorded yet." : "Loading usage data…"}</p>}
    </section>
  </section>;
}
