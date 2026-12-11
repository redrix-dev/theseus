import { useEffect, useState } from "react";
import { InferenceLabel, Project } from "../../api";
import { Indicator } from "../../incident";
import { Page } from "./attention";
import { IncidentEvidence } from "./Evidence";
import { IncidentHandoff, IncidentJournal } from "./Handoff";
import { IncidentRecovery } from "./Recovery";
import { InspectorProvider, Loading, Refused, useIncident } from "./shared";
import { IncidentStatus } from "./Status";
import { IncidentWatch } from "./Watch";
import "./incident.css";

export type { Page as IncidentPage };

export const INCIDENT_PAGES: { id: Page; label: string }[] = [
  { id: "incident", label: "Incident" },
  { id: "evidence", label: "Evidence" },
  { id: "watch", label: "Watch" },
  { id: "recovery", label: "Recovery" },
  { id: "handoff", label: "Handoff" },
  { id: "journal", label: "Journal" },
];

export function IncidentWorkspace({ page, anchor, project, inference, go, onNewThread, onOpenThread }: {
  page: Page; anchor?: string; project: Project; inference?: InferenceLabel;
  go: (page: Page | "settings" | "thread", anchor?: string) => void; onNewThread: () => void; onOpenThread: (id: string) => void;
}) {
  const { state, error, reload } = useIncident(project.id);
  const [prefill, setPrefill] = useState<Indicator>();
  const watchFor = (ind: Indicator) => { setPrefill(ind); go("watch", "new-watch"); };

  // Scroll to and focus the anchor a link named, once its section exists.
  useEffect(() => {
    if (!anchor || !state) return;
    const t = setTimeout(() => {
      const el = document.getElementById(anchor);
      if (!el) return;
      el.scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
      const target = el.querySelector<HTMLElement>("h2, input, button, summary") ?? el;
      if (!target.hasAttribute("tabindex") && target.tagName === "H2") target.setAttribute("tabindex", "-1");
      target.focus({ preventScroll: true });
    }, 30);
    return () => clearTimeout(t);
  }, [anchor, page, !!state]);

  if (!state) return <div className="view"><div className="inc-page">{error ? <Refused text={`Couldn't load the incident. ${error}`} onRetry={reload} /> : <Loading what="incident" />}</div></div>;
  return (
    <InspectorProvider projectId={project.id} onWatchFor={watchFor}>
      <div className="view inc-view">
        {error && <div className="inc-page inc-stale"><Refused text={`Showing the last loaded state; refreshing failed. ${error}`} onRetry={reload} /></div>}
        {page === "incident" && <IncidentStatus project={project} inference={inference} state={state} reload={reload} go={go} onNewThread={onNewThread} />}
        {page === "evidence" && <IncidentEvidence project={project} state={state} reload={reload} onWatchFor={watchFor} />}
        {page === "watch" && <IncidentWatch project={project} state={state} reload={reload} prefill={prefill} onPrefillUsed={() => setPrefill(undefined)} onOpenThread={onOpenThread} />}
        {page === "recovery" && <IncidentRecovery project={project} state={state} reload={reload} />}
        {page === "handoff" && <IncidentHandoff project={project} state={state} reload={reload} />}
        {page === "journal" && <IncidentJournal state={state} />}
      </div>
    </InspectorProvider>
  );
}
