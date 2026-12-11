import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { type ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";
import { api, type Artifact, type Claim, type Coverage, type Objective, type Project, type Question } from "../api";
import { outcomeLabel, sourceLabel } from "../labels";
import { usePack } from "../pack";
import { EvidenceSource } from "./EvidenceSource";
import { ProofTrace } from "./ProofTrace";
import { Markdown } from "../markdown";
import "./knowledge.css";

const sections = ["Questions", "Claims", "Coverage"] as const;
export type Section = typeof sections[number];
type Knowledge = Awaited<ReturnType<typeof api.kb>>;
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

const plural = (count: number, name: string) => `${count} ${name}${count === 1 ? "" : "s"}`;
const questionStatus = (q: Question) => q.status === "proven" && !q.answer ? "unreviewed" : q.status;
const citationsFor = (q: Question) => q.proof_claims?.length ? q.proof_claims : q.proof_claim_id ? [q.proof_claim_id] : [];

function evidenceLabel(claim: Claim) {
  if (claim.evidence_kind === "artifact") return "Matched to artifact";
  if (claim.evidence_kind === "recorded") return "Matched to recorded output";
  return claim.evidence ? "Unverified quote" : "No recorded quote";
}

function Status({ tone, children }: { tone: string; children: ReactNode }) {
  return <Badge className={`knowledge-status ${tone}`}>{children}</Badge>;
}

function QuestionStatus({ question }: { question: Question }) {
  const status = questionStatus(question);
  return <Status tone={status === "unreviewed" ? "inferred" : status}>{status}</Status>;
}

function RecordButton({ id, title, detail, selected, onSelect }: {
  id: number; title: string; detail: ReactNode; selected: boolean; onSelect: () => void;
}) {
  return <Button variant="plain" className="knowledge-record" data-record={id} aria-current={selected || undefined} onClick={onSelect}>
    <span className="knowledge-record-text">
      <strong>{title}</strong>
      <span className="knowledge-meta"><span className="mono">#{id}</span>{detail}</span>
    </span>
    <span className="knowledge-chevron" aria-hidden="true" />
  </Button>;
}

function InspectorHeader({ kind, id, title, status }: { kind: string; id: number; title: string; status: ReactNode }) {
  return <header className="knowledge-inspector-head">
    <h2 tabIndex={-1}>{title}</h2>
    <div className="knowledge-meta"><span>{kind} <span className="mono">#{id}</span></span>{status}</div>
  </header>;
}

function QuestionDetail({ question, objective, byId, artifacts, projectId, onOpenThread }: {
  question: Question; objective?: Objective; byId: Map<number, Claim>; artifacts: Artifact[]; projectId: string;
  onOpenThread: (id: string) => void;
}) {
  const cited = citationsFor(question);
  const vector = question.corroboration;
  const citationPrefix = useId();
  const artifactById = new Map(artifacts.map(artifact => [artifact.id, artifact]));

  function openCitation(id: number) {
    const citation = document.getElementById(`${citationPrefix}-${id}`) as HTMLDetailsElement | null;
    if (!citation) return;
    citation.open = true;
    citation.querySelector("summary")?.focus({ preventScroll: true });
    citation.scrollIntoView({ block: "nearest" });
  }
  return <>
    <InspectorHeader kind="Question" id={question.id} title={question.text} status={<QuestionStatus question={question} />} />
    <section className="knowledge-detail-section">
      {(question.answer || !question.last_refusal) && <>
        <h3>{question.answer ? "Recorded answer" : "Answer"}</h3>
        {question.answer ? <div className="knowledge-prose"><Markdown text={question.answer} /></div>
          : <p className="knowledge-prose muted">{question.status === "proven"
            ? "This earlier proof has no recorded answer."
            : "No answer has been established yet."}</p>}
      </>}
      {question.last_refusal && (!question.answer || !question.refusal_trace) && <div className="knowledge-refusal">
        <h3>Why the last proof was refused</h3>
        <p className="knowledge-prose">{question.last_refusal}</p>
        {question.thread_id && <Button variant="outline" size="sm" onClick={() => onOpenThread(question.thread_id)}>Open investigation thread</Button>}
      </div>}
    </section>
    {(cited.length > 0 || question.refusal_trace) && <section className="knowledge-detail-section">
      <ProofTrace question={question} cited={cited} claims={byId} artifacts={artifactById} openCitation={openCitation} />
    </section>}
    {cited.length > 0 && <section className="knowledge-detail-section">
      <h3>Cited claims <span className="knowledge-count">{cited.length}</span></h3>
      <div className="knowledge-citations">
        {cited.map(id => {
          const claim = byId.get(id);
          const evidence = question.proof_evidence?.find(item => item.claim_id === id);
          const proofArtifact = evidence?.artifact_id
            ? artifactById.get(evidence.artifact_id)
            : undefined;
          return <details key={id} id={`${citationPrefix}-${id}`} className="knowledge-disclosure">
            <summary>
              <span className="knowledge-chevron" aria-hidden="true" />
              <span>
                <strong>{claim?.claim || "Claim unavailable"}</strong>
                <span className="knowledge-meta"><span className="mono">#{id}</span>
                  {claim && <ClaimOrigin claim={claim} />}
                </span>
              </span>
            </summary>
            <div className="knowledge-disclosure-body">
              {evidence && <p className="small muted">Proof evidence · {evidence.kind === "recorded"
                ? `Recorded output${evidence.receipt_id ? ` #${evidence.receipt_id}` : ""}`
                : proofArtifact ? <ArtifactName artifact={proofArtifact} projectId={projectId} />
                : `Artifact${evidence.artifact_id ? ` #${evidence.artifact_id} (unavailable)` : ""}`}</p>}
              {claim ? <ClaimEvidence claim={claim} receiptId={evidence?.receipt_id} /> : <p className="muted">The proof cites this record. Its claim details are unavailable.</p>}
            </div>
          </details>;
        })}
      </div>
    </section>}
    {vector && <section className="knowledge-detail-section">
      <h3>Independent evidence chains</h3>
      <dl className="knowledge-vector">
        <div><dt>Source</dt><dd>{vector.source}</dd></div>
        <div><dt>Mechanism</dt><dd>{vector.mechanism}</dd></div>
        <div><dt>Acquisition</dt><dd>{vector.acquisition}</dd></div>
      </dl>
      {!!vector.unresolved?.length && <p className="small muted">Unresolved dimensions · {vector.unresolved.join(", ")}</p>}
    </section>}
    {!!question.repro?.length && <section className="knowledge-detail-section">
      <details className="knowledge-disclosure">
        <summary><span className="knowledge-chevron" aria-hidden="true" />
          <strong>{plural(question.repro.length, "recorded step")}</strong>
        </summary>
        <ol className="knowledge-steps">
          {question.repro.map((step, i) => <li key={i}>
            <strong>{step.action}</strong>
            <span className="knowledge-meta">{step.verified ? "Output matched" : "Output match unverified"}</span>
            <pre className="knowledge-quote">{step.observed}</pre>
          </li>)}
        </ol>
      </details>
    </section>}
    <section className="knowledge-detail-section">
      <h3>Question details</h3>
      <dl className="knowledge-fields">
        {objective && <div><dt>Objective</dt><dd>{objective.title}</dd></div>}
        {question.condition && <div><dt>Conditions</dt><dd>{question.condition}</dd></div>}
        <div><dt>Opened</dt><dd>{dateTime.format(question.created_at)}</dd></div>
      </dl>
    </section>
  </>;
}

function ClaimOrigin({ claim }: { claim: Claim }) {
  const pack = usePack();
  return <><span>{sourceLabel(pack, claim.source)}</span>{claim.address && <span className="mono">{claim.address}</span>}</>;
}

function ClaimEvidence({ claim, receiptId }: { claim: Claim; receiptId?: number }) {
  return <>
    <p className="knowledge-evidence-state"><Status tone={claim.evidence_kind ? "proven" : claim.evidence ? "inferred" : "plain"}>
      {evidenceLabel(claim)}
    </Status></p>
    {claim.evidence && <pre className="knowledge-quote">{claim.evidence}</pre>}
    {(receiptId || claim.evidence_kind !== "artifact") && <EvidenceSource fact={claim} receiptId={receiptId || claim.receipt_id} />}
  </>;
}

function ArtifactName({ artifact, projectId }: { artifact: Artifact; projectId: string }) {
  const name = artifact.name || artifact.sha256.slice(0, 12);
  return artifact.origin === "hash" ? <>{name}</>
    : <a href={`/api/projects/${projectId}/artifacts/${artifact.id}/blob`}>{name}</a>;
}

function ClaimDetail({ claim, related, artifacts, projectId, reload, onClaim }: {
  claim: Claim; related: Claim[]; artifacts: Artifact[]; projectId: string; reload: () => Promise<void>; onClaim: (id: number) => void;
}) {
  const pack = usePack();
  const [pending, setPending] = useState(false);
  const [artifactError, setArtifactError] = useState("");

  async function updateArtifact(update: () => Promise<unknown>) {
    setPending(true);
    setArtifactError("");
    try {
      await update();
      await reload();
    } catch (error) {
      setArtifactError(String(error));
    } finally {
      setPending(false);
    }
  }

  const linkClaims = (ids: number[]) => (
    <span className="knowledge-links">{ids.map(id => <Button variant="outline" size="sm" key={id} onClick={() => onClaim(id)}>Claim #{id}</Button>)}</span>
  );
  return <>
    <InspectorHeader kind="Claim" id={claim.id} title={claim.claim}
      status={<Status tone={claim.confidence}>{claim.confidence}</Status>} />
    {claim.assumed && <section className="knowledge-detail-section">
      <h3>Assumption</h3>
      <p><Status tone="inferred">{claim.assumed === "assumed_false" ? "Assumed false" : "Assumed true"}</Status></p>
      <p className="knowledge-prose">{claim.assumed_reason || "No reason recorded."} Assumed claims are ineligible for proof.</p>
    </section>}
    <section className="knowledge-detail-section">
      <h3>Evidence</h3>
      <ClaimEvidence claim={claim} />
    </section>
    <section className="knowledge-detail-section">
      <h3>Provenance</h3>
      <dl className="knowledge-fields">
        <div><dt>Source</dt><dd>{sourceLabel(pack, claim.source)}</dd></div>
        {claim.address && <div><dt>Address</dt><dd className="mono">{claim.address}</dd></div>}
        {claim.qualifier?.source_ref && <div><dt>Source reference</dt><dd>{claim.qualifier.source_ref}</dd></div>}
        {claim.qualifier?.environment && <div><dt>Environment</dt><dd>{claim.qualifier.environment}</dd></div>}
        {claim.receipt_id ? <div><dt>Recorded output</dt><dd className="mono">#{claim.receipt_id}</dd></div> : null}
        <div><dt>Recorded by</dt><dd>{claim.agent}</dd></div>
        <div><dt>Recorded</dt><dd>{dateTime.format(claim.created_at)}</dd></div>
      </dl>
    </section>
    {(!!claim.derived_from?.length || !!claim.supersedes?.length || !!related.length) && <section className="knowledge-detail-section">
      <h3>Related claims</h3>
      <dl className="knowledge-fields">
        {!!claim.derived_from?.length && <div><dt>Derived from</dt><dd>{linkClaims(claim.derived_from)}</dd></div>}
        {!!claim.supersedes?.length && <div><dt>Supersedes</dt><dd>{linkClaims(claim.supersedes)}{claim.supersede_reason && <p>{claim.supersede_reason}</p>}</dd></div>}
        {!!related.length && <div><dt>Superseded by</dt><dd>{linkClaims(related.map(item => item.id))}</dd></div>}
      </dl>
    </section>}
    {(claim.source === "operator" || artifacts.length > 0) && <section className="knowledge-detail-section">
      <h3>Artifacts</h3>
      {artifacts.length === 0 && <p className="muted">No artifacts attached.</p>}
      {artifacts.map(artifact => {
        const name = artifact.name || artifact.sha256.slice(0, 12);
        return <div key={artifact.id} className="knowledge-artifact">
          <div><ArtifactName artifact={artifact} projectId={projectId} />
            <span className="knowledge-meta">{artifact.origin === "hash" ? "Hash only" : `${artifact.size} bytes`}</span></div>
          {claim.source === "operator" && <Button variant="outline" size="sm" disabled={pending} aria-label={`Remove ${name}`}
            onClick={() => updateArtifact(() => api.deleteArtifact(projectId, artifact.id))}>Remove</Button>}
        </div>;
      })}
      {claim.source === "operator" && <label className="knowledge-file">
        <span>Attach artifact</span>
        <Input type="file" disabled={pending} onChange={event => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) void updateArtifact(() => api.uploadArtifact(projectId, claim.id, file));
        }} />
      </label>}
      {pending && <p className="muted" role="status">Updating artifacts…</p>}
      {artifactError && <p className="err" role="alert">Couldn’t update artifacts. {artifactError}</p>}
    </section>}
  </>;
}

function CoverageStatus({ entry }: { entry: Coverage }) {
  const pack = usePack();
  return <Status tone={entry.outcome === "needs_follow_up" ? "inferred" : "plain"}>{outcomeLabel(pack, entry.outcome)}</Status>;
}

export function KnowledgeView({ ws, onOpenThread, initialSection = "Questions", initialRecordId }: {
  ws: Project; onOpenThread: (id: string) => void; initialSection?: Section; initialRecordId?: number;
}) {
  const [data, setData] = useState<Knowledge>();
  const [error, setError] = useState("");
  const [section, setSection] = useState<Section>(initialSection);
  const [selected, setSelected] = useState<Partial<Record<Section, number>>>(() => ({ [initialSection]: initialRecordId }));
  const [filter, setFilter] = useState("");
  const [confidence, setConfidence] = useState("");
  const [questionFilter, setQuestionFilter] = useState("");
  const [followUp, setFollowUp] = useState(false);
  const [mobileDetail, setMobileDetail] = useState(initialRecordId !== undefined);
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState("");
  const [verifyError, setVerifyError] = useState("");
  const generation = useRef(0);
  const view = useRef<HTMLDivElement>(null);
  const isNarrow = () => matchMedia("(max-width: 1000px)").matches;

  const load = useCallback(async () => {
    const request = ++generation.current;
    try {
      const knowledge = await api.kb(ws.id);
      if (request !== generation.current) return;
      setData(knowledge);
      setError("");
    } catch (err) {
      if (request === generation.current) setError(String(err));
    }
  }, [ws.id]);

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      await load();
      if (active) timer = setTimeout(poll, 3000);
    }
    void poll();
    return () => { active = false; generation.current++; clearTimeout(timer); };
  }, [load]);

  const objectives = data?.objectives ?? [];
  const questions = data?.questions ?? [];
  const claims = data?.claims ?? [];
  const coverage = data?.coverage ?? [];
  const artifacts = data?.artifacts ?? [];
  const objectiveById = new Map(objectives.map(objective => [objective.id, objective]));
  const byId = new Map(claims.map(claim => [claim.id, claim]));
  const needle = filter.trim().toLowerCase();
  const claimIdFilter = /^#(\d+)$/.exec(needle)?.[1];
  const filteredClaims = claims.filter(claim => (!confidence || claim.confidence === confidence)
    && (claimIdFilter ? claim.id === Number(claimIdFilter)
      : !needle || [String(claim.id), claim.claim, claim.address].some(text => text.toLowerCase().includes(needle))));
  const filteredQuestions = questions.filter(question => !questionFilter || questionStatus(question) === questionFilter);
  const filteredCoverage = coverage.filter(entry => !followUp || entry.outcome === "needs_follow_up");
  const items = { Questions: filteredQuestions, Claims: filteredClaims, Coverage: filteredCoverage };
  const activeId = items[section].find(record => record.id === selected[section])?.id ?? items[section][0]?.id;
  const activeQuestion = section === "Questions" ? questions.find(question => question.id === activeId) : undefined;
  const activeClaim = section === "Claims" && activeId !== undefined ? byId.get(activeId) : undefined;
  const activeCoverage = section === "Coverage" ? coverage.find(entry => entry.id === activeId) : undefined;
  const openedInitialRecord = initialRecordId !== undefined && activeId === initialRecordId && section === initialSection;
  useEffect(() => {
    if (openedInitialRecord) view.current?.querySelector<HTMLElement>(".knowledge-inspector h2")?.focus();
  }, [openedInitialRecord]);
  const groupedQuestions = new Map<number, Question[]>();
  for (const question of filteredQuestions) {
    const key = objectiveById.has(question.objective_id) ? question.objective_id : 0;
    const group = groupedQuestions.get(key);
    if (group) group.push(question);
    else groupedQuestions.set(key, [question]);
  }
  const totals = { Questions: questions.length, Claims: claims.length, Coverage: coverage.length };

  function selectRecord(id: number, fromInspector = false) {
    setSelected(current => ({ ...current, [section]: id }));
    setMobileDetail(true);
    requestAnimationFrame(() => {
      const inspector = view.current?.querySelector<HTMLElement>(".knowledge-inspector");
      if (inspector) inspector.scrollTop = 0;
      if (fromInspector || isNarrow()) inspector?.querySelector("h2")?.focus();
    });
  }

  function returnToList() {
    setMobileDetail(false);
    requestAnimationFrame(() => view.current?.querySelector<HTMLElement>(`[data-record="${activeId}"]`)?.focus());
  }

  async function reverify() {
    setVerifying(true);
    setVerifyResult("");
    setVerifyError("");
    try {
      const result = await api.reverifyKb(ws.id);
      setVerifyResult(`Checked ${plural(result.checked, "claim")}. Matched ${plural(result.fixed, "quote")} to recorded output.`);
      await load();
    } catch (err) {
      setVerifyError(String(err));
    } finally {
      setVerifying(false);
    }
  }

  return <div ref={view} className="view knowledge-view">
    <Tabs className="knowledge-tabs-root" value={section} onValueChange={(value) => {
      const next = sections.find(name => name === value);
      if (!next || next === section) return;
      setMobileDetail(false);
      setSection(next);
    }}>
    <TabsList className="knowledge-tabs" aria-label="Knowledge section">
      {sections.map(name => <TabsTrigger key={name} value={name}>{name}{data && <span>{totals[name]}</span>}</TabsTrigger>)}
    </TabsList>
    <TabsContent value={section} className="knowledge-panel">
    {error && <div className="knowledge-load-error" role="alert">
      <span>Couldn’t refresh Knowledge. {error}</span><Button variant="outline" size="sm" onClick={load}>Retry</Button>
    </div>}
    {!data && !error && <p className="knowledge-message muted" role="status">Loading knowledge…</p>}
    {data && <div className={`knowledge-layout ${activeId === undefined ? "no-selection" : mobileDetail ? "show-detail" : ""}`}>
      <section className="knowledge-ledger" aria-label={section}>
        <div className="knowledge-ledger-tools">
          {section === "Questions" && <label className="field">
            <span>Question status</span>
            <NativeSelect value={questionFilter} onChange={event => setQuestionFilter(event.target.value)}>
              <option value="">All statuses</option><option value="open">Open</option>
              <option value="proven">Proven</option><option value="unreviewed">Unreviewed</option>
            </NativeSelect>
          </label>}
          {section === "Claims" && <>
            <div className="knowledge-claim-filters">
              <label className="field"><span>Search claims</span><Input type="search" placeholder="Text, address or ID" value={filter}
                onChange={event => setFilter(event.target.value)} /></label>
              <label className="field"><span>Confidence</span>
                <NativeSelect value={confidence} onChange={event => setConfidence(event.target.value)}>
                  <option value="">All</option><option value="observed">Observed</option><option value="inferred">Inferred</option>
                </NativeSelect>
              </label>
            </div>
            <details className="knowledge-maintenance knowledge-disclosure">
              <summary><span className="knowledge-chevron" aria-hidden="true" />Quote verification</summary>
              <div className="knowledge-disclosure-body">
                <p className="small muted">Check unverified quotes against recorded tool output.</p>
                <Button variant="outline" size="sm" onClick={reverify} disabled={verifying}>{verifying ? "Checking quotes…" : "Re-verify quotes"}</Button>
                {verifyResult && <p className="small" role="status">{verifyResult}</p>}
                {verifyError && <p className="small err" role="alert">Couldn’t check quotes. {verifyError}</p>}
              </div>
            </details>
          </>}
          {section === "Coverage" && <>
            <p className="small muted">A missing coverage entry means no examination was recorded.</p>
            <label className="knowledge-check"><Checkbox checked={followUp}
              onCheckedChange={checked => setFollowUp(checked)} />Needs follow-up only</label>
          </>}
        </div>
        <div className="knowledge-records">
          {section === "Questions" && [...objectives.map(objective => [objective.id, objective.title] as const), [0, "Outside an objective"] as const].map(([id, title]) => {
            const group = groupedQuestions.get(id);
            if (!group && (!id || questionFilter)) return null;
            return <div className="knowledge-objective" key={id}>
              <h3>{title}</h3>
              {group ? group.map(question => <RecordButton key={question.id} id={question.id} title={question.text}
                selected={question.id === activeId} onSelect={() => selectRecord(question.id)}
                detail={<><QuestionStatus question={question} />
                  {citationsFor(question).length > 0 && <span>{plural(citationsFor(question).length, "citation")}</span>}
                </>} />) : <p className="small muted">No questions opened yet.</p>}
            </div>;
          })}
          {section === "Claims" && filteredClaims.map(claim => <RecordButton key={claim.id} id={claim.id} title={claim.claim}
            selected={claim.id === activeId} onSelect={() => selectRecord(claim.id)}
            detail={<>
              <Status tone={claim.confidence}>{claim.confidence}</Status><ClaimOrigin claim={claim} />
              {claim.assumed && <span>Assumed {claim.assumed === "assumed_false" ? "false" : "true"}</span>}
              {claim.confidence === "observed" && claim.evidence && !claim.evidence_kind && <span>Unverified quote</span>}
            </>} />)}
          {section === "Coverage" && filteredCoverage.map(entry => <RecordButton key={entry.id} id={entry.id} title={entry.surface}
            selected={entry.id === activeId} onSelect={() => selectRecord(entry.id)} detail={<CoverageStatus entry={entry} />} />)}
          {!items[section].length && <p className="knowledge-message muted">{totals[section]
            ? "No records match these filters."
            : section === "Questions" ? "Questions from investigation runs will appear here."
            : section === "Claims" ? "Claims recorded in this project will appear here."
            : "Coverage from investigation runs will appear here."}</p>}
        </div>
      </section>
      {activeId !== undefined && <section className="knowledge-inspector" aria-label="Selected record">
        <Button variant="outline" size="sm" className="knowledge-back" onClick={returnToList}>Back to {section.toLowerCase()}</Button>
        {activeQuestion && <QuestionDetail key={activeQuestion.id} question={activeQuestion}
          objective={objectiveById.get(activeQuestion.objective_id)} byId={byId} artifacts={artifacts} projectId={ws.id} onOpenThread={onOpenThread} />}
        {activeClaim && <ClaimDetail key={activeClaim.id} claim={activeClaim}
          related={claims.filter(claim => claim.supersedes?.includes(activeClaim.id))}
          artifacts={artifacts.filter(artifact => artifact.claim_id === activeClaim.id)}
          projectId={ws.id} reload={load} onClaim={id => {
            setFilter(byId.has(id) ? "" : `#${id}`);
            setConfidence("");
            selectRecord(id, byId.has(id));
          }} />}
        {activeCoverage && <div key={activeCoverage.id}>
          <InspectorHeader kind="Coverage" id={activeCoverage.id} title={activeCoverage.surface} status={<CoverageStatus entry={activeCoverage} />} />
          <section className="knowledge-detail-section">
            <h3>Examination notes</h3>
            <p className="knowledge-prose">{activeCoverage.note || "No note recorded."}</p>
          </section>
          <section className="knowledge-detail-section">
            <h3>Coverage details</h3>
            <dl className="knowledge-fields">
              {objectiveById.has(activeCoverage.objective_id) && <div><dt>Objective</dt><dd>{objectiveById.get(activeCoverage.objective_id)?.title}</dd></div>}
              <div><dt>Recorded by</dt><dd>{activeCoverage.agent}</dd></div>
              <div><dt>Recorded</dt><dd>{dateTime.format(activeCoverage.created_at)}</dd></div>
            </dl>
          </section>
        </div>}
      </section>}
    </div>}
    </TabsContent>
    </Tabs>
  </div>;
}
