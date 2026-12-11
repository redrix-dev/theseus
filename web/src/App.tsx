import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Activity, BookOpen, ChartNoAxesColumn, Database, FileText, LayoutGrid, ListChecks, Menu, MessageSquare, RadioTower, Settings, Shield, ShieldCheck, Wrench } from "lucide-react";
import { NativeSelect } from "@/components/ui/native-select";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, State, Thread, Project, projectPack } from "./api";
import { IncidentWorkspace, INCIDENT_PAGES, type IncidentPage } from "./views/incident/IncidentWorkspace";
import { PackProvider } from "./pack";
import { ThreadView } from "./views/Threads";
import { KnowledgeView, type Section } from "./views/Knowledge";
import { FindingsView } from "./views/Findings";
import { RequestsView } from "./views/Requests";
import { ToolsView } from "./views/Tools";
import { SettingsView } from "./views/Settings";
import { InferencePill } from "./views/InferenceAuthorization";
import { Overview } from "./views/Overview";
import { Onboarding } from "./views/Onboarding";
import { OnboardingEntrance } from "./views/OnboardingEntrance";
import { PathfinderMark } from "./BrandMark";

type Tab = "overview" | "thread" | "knowledge" | "findings" | "requests" | "tools" | "settings" | IncidentPage;

const destinations: Record<Tab, string> = {
  overview: "Overview", thread: "Threads", knowledge: "Knowledge", findings: "Assertions",
  requests: "Requests", tools: "Tools", settings: "Settings",
  ...Object.fromEntries(INCIDENT_PAGES.map(p => [p.id, p.label])) as Record<IncidentPage, string>,
};

// The destinations a project shows. A telemetry pack's project has an
// incident, which replaces the reverse-engineering Overview and Findings.
const REVENG_TABS: Tab[] = ["overview", "thread", "knowledge", "findings", "requests"];
const INCIDENT_TABS: Tab[] = [...INCIDENT_PAGES.map(p => p.id), "thread", "knowledge", "requests"];
const CONFIG_TABS: Tab[] = ["tools", "settings"];

const icons = {
  overview: LayoutGrid,
  thread: MessageSquare,
  knowledge: BookOpen,
  findings: Shield,
  requests: ChartNoAxesColumn,
  tools: Wrench,
  settings: Settings,
  incident: Activity,
  evidence: Database,
  watch: RadioTower,
  recovery: ShieldCheck,
  handoff: FileText,
  journal: ListChecks,
};

function Icon({ tab }: { tab: Tab }) {
  const Glyph = icons[tab];
  return <Glyph aria-hidden="true" size={16} strokeWidth={1.7} />;
}

// The wordmark: THESEUS carries the product identity in the UI; the repo
// and project stay "deck" everywhere else.
function Wordmark() {
  return (
    <div className="wordmark">
      <span className="wordmark-text">THESEUS</span>
    </div>
  );
}

const remember = (k: string, v?: string) => {
  try {
    if (v === undefined) return localStorage.getItem(k) ?? "";
    localStorage.setItem(k, v);
  } catch {
    /* storage unavailable */
  }
  return "";
};

export function App() {
  const [state, setState] = useState<State | null>(null);
  const [loadErr, setLoadErr] = useState("");
  const [wsId, setWsId] = useState(remember("ws"));
  const [threadList, setThreads] = useState<Thread[]>([]);
  const [threadId, setThreadId] = useState("");
  const threadLoad = useRef(0);
  const [tab, setTab] = useState<Tab>("overview");
  const [settingsSection, setSettingsSection] = useState<"Project" | "Inference">("Project");
  const [knowledgeSection, setKnowledgeSection] = useState<Section>("Questions");
  const [knowledgeRecordId, setKnowledgeRecordId] = useState<number>();
  const [findingsPlanId, setFindingsPlanId] = useState<number>();
  const [incidentAnchor, setIncidentAnchor] = useState<string>();
  const [menuOpen, setMenuOpen] = useState(false);
  const [entered, setEntered] = useState(false);
  const pageHeading = useRef<HTMLHeadingElement>(null);
  const menuTrigger = useRef<HTMLButtonElement>(null);
  const menuNavigation = useRef(false);
  const reload = useCallback(async () => {
    try {
      const s = await api.state();
      setState(s);
      setLoadErr("");
      return s;
    } catch (e) {
      setLoadErr(String(e));
      return null;
    }
  }, []);

  useEffect(() => {
    reload();
    const t = setInterval(reload, 4000); // running-thread indicators
    return () => clearInterval(t);
  }, [reload]);

  const ws: Project | undefined =
    state?.projects.find((w) => w.id === wsId) ?? state?.projects[0];
  const setupComplete = !!ws && !!state?.profiles.length;
  const threadHeading = tab === "thread" ? threadId : undefined;

  const threads = threadList.filter(t => t.project_id === ws?.id);

  const loadThreads = useCallback(async () => {
    if (!ws || !entered || !setupComplete) return;
    const generation = ++threadLoad.current;
    const ts = await api.threads(ws.id);
    if (generation !== threadLoad.current) return;
    setThreads(ts);
    setThreadId((cur) => (ts.some((t) => t.id === cur) ? cur : ts[0]?.id ?? ""));
  }, [ws?.id, entered, setupComplete]);

  useEffect(() => {
    loadThreads();
    return () => { threadLoad.current++; };
  }, [loadThreads]);
  useEffect(() => {
    if (entered && setupComplete) pageHeading.current?.focus();
  }, [entered, setupComplete, tab, threadHeading, ws?.id]);
  useEffect(() => {
    if (!menuOpen) return;
    const narrow = matchMedia("(max-width: 760px)");
    function hideWhenWide(event: MediaQueryListEvent) {
      if (!event.matches) setMenuOpen(false);
    }
    narrow.addEventListener("change", hideWhenWide);
    return () => narrow.removeEventListener("change", hideWhenWide);
  }, [menuOpen]);

  if (loadErr && !state) return <div className="empty">Cannot reach the THESEUS server: {loadErr}</div>;
  if (!state) return <div className="empty">Loading…</div>;
  if (!entered) return <OnboardingEntrance resume={setupComplete} onEnter={() => setEntered(true)} />;
  if (!ws || !setupComplete)
    return (
      <Onboarding
        state={state}
        onDone={async (id) => {
          setWsId(id);
          remember("ws", id);
          await reload();
        }}
      />
    );

  const newThread = async () => {
    const t = await api.createThread(ws.id);
    await loadThreads();
    setThreadId(t.id);
    setTab("thread");
    setMenuOpen(false);
  };

  const newDynamicThread = async () => {
    const t = await api.createThread(ws.id, "dynamic");
    await loadThreads();
    setThreadId(t.id);
    setTab("thread");
  };

  const openThread = (id: string) => {
    setThreadId(id);
    setTab("thread");
    loadThreads();
  };

  const pack = projectPack(state, ws);
  const inferenceLabel = state.inference?.[ws.id];
  const projectTabs = pack.telemetry ? INCIDENT_TABS : REVENG_TABS;
  // A destination the project's pack does not have falls back to its first:
  // switching from a reverse-engineering project to an incident lands on the
  // incident, not on an Overview that has nothing to say about telemetry.
  const view: Tab = projectTabs.includes(tab) || CONFIG_TABS.includes(tab) ? tab : projectTabs[0];
  const dynamicLane = !pack.lanes?.length || pack.lanes.includes("dynamic");
  const disclosure = pack.disclosure_label;
  const findingLabel = disclosure ? `${disclosure}${disclosure.endsWith("s") ? "" : "s"}` : destinations.findings;
  const goIncident = (page: IncidentPage | "settings" | "thread", anchor?: string) => {
    if (page === "thread") { void newThread(); return; }
    setIncidentAnchor(anchor);
    setTab(page);
  };
  function closeNavigationForDestination() {
    if (menuOpen) menuNavigation.current = true;
    setMenuOpen(false);
  }

  const projectNavigation = <>
        <div className="sidebar-head">
          <div className="brand">
            <PathfinderMark className="brand-mark" />
            <Wordmark />
          </div>
          <label className="field">
            <span>Project</span>
            <NativeSelect
              value={ws.id}
              onChange={(e) => {
                setThreadId("");
                setTab("overview"); // falls back to the project's first destination
                setIncidentAnchor(undefined);
                closeNavigationForDestination();
                setWsId(e.target.value);
                remember("ws", e.target.value);
              }}
            >
              {state.projects.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.name}
                </option>
              ))}
            </NativeSelect>
          </label>
          {(["Project", "Configuration"] as const).map(group => <nav key={group} className="destinations" aria-label={group}>
            {group === "Configuration" && <span className="nav-group">{group}</span>}
            {(group === "Configuration" ? CONFIG_TABS : projectTabs).map((key) => (
              <Button variant="plain" key={key} className="destination" aria-current={view === key ? "page" : undefined}
                onClick={() => {
                  if (key !== view) {
                    if (key === "knowledge") setKnowledgeRecordId(undefined);
                    if (key === "findings") setFindingsPlanId(undefined);
                  }
                  setIncidentAnchor(undefined);
                  setTab(key);
                  closeNavigationForDestination();
                  if (key === view) pageHeading.current?.focus();
                }}>
                <Icon tab={key} />{key === "findings" ? findingLabel : destinations[key]}
              </Button>
            ))}
          </nav>)}
        </div>
        <details className="thread-library" key={view === "thread" ? "reading" : "project"} open={view === "thread"}>
          <summary>Recent threads <span>{threads.length}</span></summary>
        <div className="thread-heading">
          <Button variant="outline" size="sm" onClick={() => { newThread(); closeNavigationForDestination(); }} aria-label="New thread">+ New</Button>
          {dynamicLane && <Button variant="outline" size="sm" onClick={() => { newDynamicThread(); closeNavigationForDestination(); }} title="Chat-first hunting: you steer every turn, probes run through run_step">
            + Dynamic chat
          </Button>}
        </div>
        <div className="thread-list">
          {threads.length === 0 && <div className="muted small empty-list">No threads yet.</div>}
          {threads.map((t) => (
            <Button variant="plain" key={t.id} className={`thread-item ${t.id === threadId && view === "thread" ? "active" : ""}`}
              title={t.title} onClick={() => { setThreadId(t.id); setTab("thread"); closeNavigationForDestination(); }}>
              {state.running.includes(t.id) && <span className="dot" title="running" />}
              {t.kind !== "static" && <Badge className={`${t.kind === "execution" ? "worker" : "plain"}`}>{t.kind}</Badge>}
              <span className="title">{t.title}</span>
            </Button>
          ))}
        </div>
        </details>
  </>;

  return (
    <PackProvider value={pack}>
    <Dialog open={menuOpen} onOpenChange={open => {
      if (open) menuNavigation.current = false;
      setMenuOpen(open);
    }}>
    <div className="app">
      <a className="skip-to-content" href="#project-content" onClick={() => pageHeading.current?.focus()}>Skip to content</a>
      <aside className="sidebar" aria-label="Project navigation">{projectNavigation}</aside>
      <DialogContent className="mobile-navigation inset-y-0 start-0 end-auto top-0 left-0 max-w-[min(20rem,90vw)] translate-x-0 translate-y-0 overflow-y-auto rounded-none p-0 sm:max-w-[min(20rem,90vw)]"
        finalFocus={() => menuNavigation.current ? pageHeading.current : menuTrigger.current}>
        <DialogTitle className="sr-only">Project navigation</DialogTitle>
        {projectNavigation}
      </DialogContent>
      <main className="main" id="project-content">
        <header className="page-head">
          <DialogTrigger render={<Button ref={menuTrigger} variant="outline" className="mobile-menu" />}>
            <Menu aria-hidden="true" /> Menu
          </DialogTrigger>
          <div>
            <div className="breadcrumb">{ws.name}{view === "thread" && " / Threads"}{pack.telemetry && INCIDENT_TABS.includes(view) && view !== "incident" && " / Incident"}</div>
            <h1 ref={pageHeading} tabIndex={-1}>{view === "overview" ? "Project overview" : view === "incident" ? "Incident status" : view === "thread" ? threads.find((t) => t.id === threadId)?.title || "Threads" : view === "findings" ? findingLabel : destinations[view]}</h1>
          </div>
          {inferenceLabel && (
            <div className="inf-indicator">
              <button type="button" title="Open inference authorization" onClick={() => { setSettingsSection("Inference"); setTab("settings"); }}>
                <InferencePill label={inferenceLabel.label} tone={inferenceLabel.tone} />
              </button>
            </div>
          )}
        </header>
        {inferenceLabel?.disclosure && inferenceLabel.preset === "approved_external" && view !== "settings" && <p className="inf-banner" role="note">{inferenceLabel.disclosure}</p>}
        {pack.telemetry && INCIDENT_PAGES.some(p => p.id === view) && <IncidentWorkspace key={ws.id} page={view as IncidentPage} anchor={incidentAnchor}
          project={ws} inference={inferenceLabel} go={goIncident} onNewThread={newThread} onOpenThread={openThread} />}
        {view === "overview" && <Overview key={ws.id} projectId={ws.id} threads={threads} running={state.running}
          onThread={openThread} onNew={newThread} onThreads={() => setTab("thread")} onTools={() => setTab("tools")}
          onKnowledge={(section, recordId) => {
            setKnowledgeSection(section);
            setKnowledgeRecordId(recordId);
            setTab("knowledge");
          }} onPlan={planId => { setFindingsPlanId(planId); setTab("findings"); }} />}
        {view === "thread" &&
          (threadId ? (
            <ThreadView
              key={threadId}
              threadId={threadId}
              running={state.running.includes(threadId)}
              onNewThread={newThread}
              onChange={() => {
                reload();
                loadThreads();
              }}
              onDelete={async () => {
                await api.deleteThread(threadId);
                setThreadId("");
                loadThreads();
              }}
            />
          ) : (
            <div className="empty">
              <Button onClick={newThread}>
                Start a thread
              </Button>
            </div>
          ))}
        {view === "knowledge" && <KnowledgeView key={ws.id} ws={ws} onOpenThread={openThread}
          initialSection={knowledgeSection} initialRecordId={knowledgeRecordId} />}
        {view === "findings" && <FindingsView key={ws.id} ws={ws} onOpenThread={openThread} initialPlanId={findingsPlanId} />}
        {view === "requests" && <RequestsView ws={ws} threadId={threadId} onOpenThread={openThread} />}
        {view === "tools" && <ToolsView key={ws.id} ws={ws} onSaved={reload} />}
        {view === "settings" && <SettingsView key={ws.id + settingsSection} state={state} ws={ws} onSaved={reload} initialSection={settingsSection} />}
      </main>
    </div>
    </Dialog>
    </PackProvider>
  );
}
