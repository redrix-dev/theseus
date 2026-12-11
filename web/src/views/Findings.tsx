import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, Procedure, Assertion, Project } from "../api";
import { Markdown } from "../markdown";

const STATUSES = ["candidate", "reported", "accepted", "rejected", "duplicate"];

export function FindingsView({ ws, onOpenThread, initialPlanId }: {
  ws: Project; onOpenThread: (id: string) => void; initialPlanId?: number;
}) {
  const [findings, setFindings] = useState<Assertion[]>([]);
  const [plans, setPlans] = useState<Procedure[]>([]);
  const [runs, setRuns] = useState<Record<number, { step_index: number; description: string; script: string; output: string; exit_code: number; duration_ms: number }[]>>({});
  const [report, setReport] = useState<{ id: number; text: string } | null>(null);
  const [refusal, setRefusal] = useState<{ plan: Procedure; reason: string } | null>(null);
  const [err, setErr] = useState("");
  const [planBusy, setPlanBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [decision, setDecision] = useState("");
  const generation = useRef(0);
  const reportTrigger = useRef<HTMLButtonElement | null>(null);
  const refusalTrigger = useRef<HTMLButtonElement | null>(null);

  const load = useCallback(async () => {
    const request = ++generation.current;
    try {
      const [currentFindings, currentPlans] = await Promise.all([api.assertions(ws.id), api.procedures(ws.id)]);
      if (request !== generation.current) return;
      setFindings(currentFindings ?? []);
      setPlans(currentPlans ?? []);
      setLoaded(true);
      setLoadError("");
      const activeRuns = await Promise.all((currentPlans ?? []).filter(plan => plan.status === "executing")
        .map(async plan => [plan.id, (await api.planRuns(ws.id, plan.id)) ?? []] as const));
      if (request === generation.current && activeRuns.length) {
        setRuns(existing => ({ ...existing, ...Object.fromEntries(activeRuns) }));
      }
    } catch (error) {
      if (request === generation.current) setLoadError(String(error));
    }
  }, [ws.id]);
  useEffect(() => {
    load();
    const t = setInterval(load, 3000);
    return () => { clearInterval(t); generation.current++; };
  }, [load]);

  const setStatus = async (f: Assertion, status: string) => {
    setErr("");
    try {
      await api.setAssertionStatus(ws.id, f.id, status);
      load();
    } catch (e) {
      setErr(String(e));
    }
  };

  const draftPlan = async (f: Assertion) => {
    setErr("");
    setPlanBusy(true);
    try {
      await api.draftProcedure(ws.id, f.id);
      load();
    } catch (e) {
      setErr(String(e));
    } finally {
      setPlanBusy(false);
    }
  };

  const decidePlan = async (p: Procedure, status: "approved" | "refused", reason = "") => {
    setErr("");
    setDecision("");
    setPlanBusy(true);
    try {
      await api.setPlanStatus(ws.id, p.id, status, reason);
      await load();
      setRefusal(null);
      setDecision(status === "approved" ? "Plan approved. Start a validation chat or run the approved steps." : "Plan refused.");
    } catch (e) {
      setErr(String(e));
    } finally {
      setPlanBusy(false);
    }
  };

  const runPlan = async (p: Procedure, op: "execute" | "resume" | "abort") => {
    setErr("");
    try {
      if (op === "execute") await api.executeProcedure(ws.id, p.id);
      if (op === "resume") await api.resumePlan(ws.id, p.id);
      if (op === "abort") await api.abortPlan(ws.id, p.id);
      load();
    } catch (e) {
      setErr(String(e));
    }
  };

  const viewReplay = (p: Procedure) => {
    window.open(`/api/projects/${ws.id}/plans/${p.id}/runs/export`, "_blank");
  };

  const openReport = async (f: Assertion) => {
    setErr("");
    try {
      const text = await api.assertionReport(ws.id, f.id);
      setReport({ id: f.id, text });
    } catch (e) {
      setErr(String(e));
    }
  };

  const openExecThread = async (id: number) => {
    setErr("");
    try {
      const t = await api.execThread(ws.id, id);
      onOpenThread(t.id);
    } catch (e) {
      setErr(String(e));
    }
  };

  function reviewPlan(id: number) {
    const plan = document.getElementById(`validation-plan-${id}`) as HTMLDetailsElement | null;
    if (!plan) return;
    plan.open = true;
    plan.querySelector("summary")?.focus();
    plan.scrollIntoView({ block: "nearest" });
  }
  const initialPlanAvailable = plans.some(plan => plan.id === initialPlanId);
  useEffect(() => {
    if (initialPlanId !== undefined && initialPlanAvailable) reviewPlan(initialPlanId);
  }, [initialPlanAvailable, initialPlanId]);
  const chatPlans = new Map<number, number>();
  for (const plan of plans) {
    if (["approved", "executing", "completed"].includes(plan.status) && !chatPlans.has(plan.assertion_id)) {
      // The server opens the first eligible plan for the finding.
      chatPlans.set(plan.assertion_id, plan.id);
    }
  }

  return (
    <div className="view findings-view">
      <div className="pad">
        <Card>
          <div className="row" style={{ marginBottom: 10 }}>
            <h3 style={{ margin: 0 }}>Findings</h3>
            <span className="muted small">
              {loaded ? `${findings.length} recorded` : "Findings supported by recorded claims"}
            </span>
          </div>
          {loadError && <div className="row" role="status"><span className="err">Couldn’t load the findings. {loadError}</span>
            <Button variant="outline" size="sm" onClick={load}>Retry</Button></div>}
          {!loaded && !loadError && <p className="muted" role="status">Loading findings…</p>}
          {loaded && findings.length === 0 && <p className="muted">No findings yet. Findings will appear here when a run records them.</p>}
          {findings.map((f) => {
            const related = plans.filter(plan => plan.assertion_id === f.id);
            const reviewable = related.find(plan => plan.status === "draft")
              ?? related.find(plan => ["approved", "executing", "completed"].includes(plan.status));
            return (
            <div key={f.id} className="finding-row">
              <div className="row">
                <Badge className={`sev-${f.assessment}`}>{f.assessment}</Badge>
                <b>{f.title}</b>
                <label className="finding-status small">
                  <span>Disclosure status</span>
                  <NativeSelect value={f.status} onChange={(event) => setStatus(f, event.target.value)}>
                    {STATUSES.map(status => <option key={status} value={status}>{status[0].toUpperCase() + status.slice(1)}</option>)}
                  </NativeSelect>
                </label>
              </div>
              <p className="finding-summary">{f.summary}</p>
              <p className="small muted finding-refs">
                {(f.claim_ids?.length ? f.claim_ids.map(id => `Claim #${id}`).join(", ") : "No cited claims")}
                {f.repro?.length > 0 && ` · ${f.repro.length} recorded ${f.repro.length === 1 ? "step" : "steps"}`}
                {` · Objective #${f.objective_id}`}
              </p>
              <div className="row finding-actions">
                {reviewable && <Button size="sm" onClick={() => reviewPlan(reviewable.id)}>
                  {reviewable.status === "draft" ? "Review draft plan" : "Open validation plan"}
                </Button>}
                <Button variant={reviewable ? "outline" : "default"} size="sm" disabled={planBusy} onClick={() => draftPlan(f)}>
                  {reviewable ? "Draft another plan" : "Draft validation plan"}
                </Button>
                <Button variant="outline" size="sm" onClick={(event) => {
                  reportTrigger.current = event.currentTarget;
                  void openReport(f);
                }}>View report</Button>
              </div>
            </div>
            );
          })}
          {err && <div className="err small" role="alert">{err}</div>}
        </Card>

        {plans.length > 0 && (
          <Card>
            <div className="row" style={{ marginBottom: 10 }}>
              <h3 style={{ margin: 0 }}>Validation plans</h3>
              <span className="muted small">{plans.some(plan => plan.status === "draft")
                ? "Review the steps before approving a draft." : "See recorded steps and outcomes."}</span>
            </div>
            {decision && <p className="small" role="status">{decision}</p>}
            {plans.map((p) => (
              <details key={p.id} id={`validation-plan-${p.id}`} className="plan-row" open={p.status === "executing"}>
                <summary className="plan-summary">
                  <Badge className={`plan-${p.status}`}>{p.status.slice(0, 1).toUpperCase() + p.status.slice(1)}</Badge>
                  <b>{p.title || `validation plan for finding ${p.assertion_id}`}</b>
                  <span className="muted small">{findings.find(finding => finding.id === p.assertion_id)?.title ?? `Finding #${p.assertion_id}`}</span>
                  {p.steps?.length > 0 && <span className="muted small">{p.steps.length} {p.steps.length === 1 ? "step" : "steps"}</span>}
                  {p.refuse_reason && <span className="err small">refused: {p.refuse_reason}</span>}
                </summary>
                <div className="plan-body">
                {p.hypotheses?.length > 0 && (
                  <div className="small" style={{ marginTop: 6 }}>
                    <b>Hypotheses:</b>
                    {p.hypotheses.map((h, i) => (
                      <div key={i} className="small">
                        {h.class} → {h.target_class} (poe {h.poe_level}): {h.claim}
                        {h.grounded_in?.length > 0 && <span className="muted"> — grounded in claims {h.grounded_in.join(", ")}</span>}
                      </div>
                    ))}
                  </div>
                )}
                {p.steps?.length > 0 && (
                  <div style={{ marginTop: 6 }}>
                    <b className="small">{p.status === "draft" ? "Steps to review before approval" : "Recorded plan steps"}</b>
                    {p.steps.map((s, i) => (
                      <details key={i} className="plan-step" open={p.status === "draft"}>
                        <summary className="small">
                          <b>{i + 1}. {s.description}</b> <Badge className="plain">{s.tool}</Badge>
                          {s.placeholder && <Badge className="worker">captures {s.placeholder}</Badge>}
                          {s.promotes && <span className="muted"> → {s.promotes}</span>}
                        </summary>
                        <div>
                          {s.script && <pre className="mono">{s.script}</pre>}
                          {s.expected && <div className="small muted">Expected observation · {s.expected}</div>}
                        </div>
                      </details>
                    ))}
                  </div>
                )}
                {p.no_go && (
                  <div className="small" style={{ marginTop: 6 }}>
                    <b>NO-GO:</b> <span className="err">{p.no_go}</span>
                  </div>
                )}
                {runs[p.id]?.length > 0 && (
                  <div style={{ marginTop: 8 }}>
                    <b className="small">Executed steps:</b>
                    {(runs[p.id] ?? []).map((r, i) => (
                      <div key={i} className="plan-step">
                        <div className="small">
                          {r.step_index + 1}. {r.description}{" "}
                          <Badge className={`${r.exit_code === 0 ? "proven" : "err"}`}>exit {r.exit_code}</Badge>{" "}
                          <span className="muted">{r.duration_ms}ms</span>
                        </div>
                        <pre className="mono small" style={{ maxHeight: 120 }}>{r.output}</pre>
                      </div>
                    ))}
                  </div>
                )}
                <details className="small" style={{ marginTop: 6 }}>
                  <summary className="muted">Standing scope (echoed into every validation plan)</summary>
                  <div className="muted small" style={{ whiteSpace: "pre-wrap" }}>{p.scope}</div>
                </details>
                <div className="row plan-actions">
                  {p.status === "draft" && (
                    <>
                      <Button variant="destructive" size="sm"
                        disabled={planBusy}
                        onClick={event => {
                          refusalTrigger.current = event.currentTarget;
                          setErr("");
                          setRefusal({ plan: p, reason: "" });
                        }}
                      >
                        Refuse
                      </Button>
                      <Button size="sm"
                        disabled={planBusy}
                        onClick={() => decidePlan(p, "approved")}
                      >
                        Approve plan
                      </Button>
                    </>
                  )}
                  {["approved", "executing", "completed"].includes(p.status) && <div className="plan-next">
                    {p.status === "approved" && <div>
                      <Button size="sm" onClick={() => runPlan(p, "execute")}>Run approved steps</Button>
                      <span className="small muted">Runs the recorded steps in order.</span>
                    </div>}
                      {chatPlans.get(p.assertion_id) === p.id && <div>
                      <Button variant="outline" size="sm" onClick={() => openExecThread(p.assertion_id)}>Open validation chat</Button>
                      <span className="small muted">Opens a thread with the approved plan.</span>
                      </div>}
                  </div>}
                  {p.status === "executing" && (
                    <>
                      <Button variant="outline" size="sm"
                        title="Continue past the failed step"
                        onClick={() => runPlan(p, "resume")}
                      >
                        Resume
                      </Button>
                      <Button variant="destructive" size="sm"
                        onClick={() => runPlan(p, "abort")}
                      >
                        Abort
                      </Button>
                    </>
                  )}
                  {(p.status === "completed" || p.status === "aborted") && (
                    <Button variant="outline" size="sm"
                      title="The replayable record of every step and output"
                      onClick={() => viewReplay(p)}
                    >
                      Run appendix
                    </Button>
                  )}
                </div>
                </div>
              </details>
            ))}
          </Card>
        )}

        <Dialog open={report !== null} onOpenChange={open => { if (!open) setReport(null); }}>
          <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-3xl" finalFocus={reportTrigger}>
            <DialogHeader><DialogTitle>Disclosure report · Finding #{report?.id}</DialogTitle></DialogHeader>
            <div className="md report">{report && <Markdown text={report.text} />}</div>
          </DialogContent>
        </Dialog>
        <Dialog open={refusal !== null} onOpenChange={open => { if (!open && !planBusy) setRefusal(null); }}>
          <DialogContent showCloseButton={false} finalFocus={refusalTrigger}>
            <DialogHeader>
              <DialogTitle>Refuse validation plan</DialogTitle>
              <DialogDescription>{refusal?.plan.title || "Record why this plan should be refused."}</DialogDescription>
            </DialogHeader>
            <label className="field"><span>Reason</span>
              <Textarea value={refusal?.reason ?? ""} disabled={planBusy}
                onChange={event => setRefusal(value => value && { ...value, reason: event.target.value })} />
            </label>
            {err && <p className="err" role="alert">{err}</p>}
            <DialogFooter>
              <DialogClose render={<Button variant="outline" disabled={planBusy} />}>Cancel</DialogClose>
              <Button variant="destructive" disabled={planBusy} onClick={() => refusal && decidePlan(refusal.plan, "refused", refusal.reason)}>
                {planBusy ? "Saving…" : "Refuse plan"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    </div>
  );
}
