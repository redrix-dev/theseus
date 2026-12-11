import { randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";
import type { Assertion, DeckEvent, Procedure, Profile, State, Thread } from "./src/api";
import {
  breakdown, emptyKnowledge, makePlan, makeProject, sampleCalls, sampleEvents, sampleFinding,
  sampleKnowledge, sampleProjectId, sampleThreads, seedState, toolCatalog,
} from "./src/mock/fixtures";

async function readJSON<T>(request: IncomingMessage): Promise<T> {
  request.setEncoding("utf8");
  let body = "";
  for await (const chunk of request) body += chunk;
  return JSON.parse(body);
}

function maskProfile({ api_key, clear_key, ...profile }: Profile): Profile {
  return { ...profile, has_key: !clear_key && Boolean(api_key || profile.has_key) };
}

export function mockApi(empty: boolean): Plugin {
  return {
    name: "theseus-mock-api",
    configureServer(server) {
      const state = seedState(empty);
      let threads = empty ? [] : structuredClone(sampleThreads);
      let events = empty ? [] : [...sampleEvents];
      const findings = new Map<string, Assertion[]>();
      const plans = new Map<string, Procedure[]>();
      if (!empty) {
        findings.set(sampleProjectId, [structuredClone(sampleFinding)]);
        plans.set(sampleProjectId, [makePlan(sampleFinding, 1)]);
      }
      const streams = new Map<string, Set<ServerResponse>>();
      const runs = new Map<string, { id: string; timers: NodeJS.Timeout[] }>();
      let nextEventId = sampleEvents.length + 1;

      function emit(thread: Thread, run_id: string, kind: string, payload: DeckEvent["payload"], agent = "lead") {
        const event: DeckEvent = {
          id: nextEventId++, thread_id: thread.id, agent, kind, payload, created_at: Date.now(),
        };
        if (kind !== "delta") events.push(event);
        for (const stream of streams.get(thread.id) ?? []) stream.write(`data: ${JSON.stringify(event)}\n\n`);
      }

      function finish(thread: Thread, reason: string) {
        const run = runs.get(thread.id);
        if (!run) return false;
        run.timers.forEach(clearTimeout);
        runs.delete(thread.id);
        state.running = state.running.filter(id => id !== thread.id);
        emit(thread, run.id, "run_end", { reason, turns: reason === "completed" ? 1 : 0 });
        return true;
      }

      function createThread(project_id: string, kind: Thread["kind"], plan_id?: number) {
        const now = Date.now();
        const thread: Thread = { id: randomUUID(), project_id, kind, plan_id, title: "New thread", created_at: now, updated_at: now };
        threads.unshift(thread);
        return thread;
      }

      function deleteThread(thread: Thread) {
        finish(thread, "cancelled");
        threads = threads.filter(item => item.id !== thread.id);
        events = events.filter(event => event.thread_id !== thread.id);
        for (const stream of streams.get(thread.id) ?? []) stream.end();
      }

      server.middlewares.use("/api", (request, response) => {
        const url = new URL(request.url ?? "/", "http://mock.local");
        const [resource, id, child, item, action] = url.pathname.split("/").slice(1);
        const route = `${request.method} ${url.pathname}`;
        const json = (data: unknown, status = 200) => {
          response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
          response.end(JSON.stringify(data));
        };
        const missing = () => json({ error: `Mock API route unavailable: ${route}` }, 404);

        async function handle() {
          switch (route) {
            case "GET /state": return json(state);
            case "PUT /profiles":
              state.profiles = (await readJSON<State["profiles"]>(request)).map(maskProfile);
              return json(state);
            case "PUT /models": {
              const { profiles, connections } = await readJSON<Pick<State, "profiles" | "connections">>(request);
              state.profiles = profiles.map(maskProfile);
              state.connections = connections.map(({ api_key, clear_key, ...connection }) => ({
                ...connection, has_key: !clear_key && Boolean(api_key || connection.has_key || connection.from_profile),
              }));
              return json(state);
            }
            case "POST /profiles/probe":
              return json({
                ok: true, verdict: "native", detail: "Simulated tool-calling result", text: "", thinking: "", thinking_chars: 0,
                stop_reason: "tool_calls", max_tokens: 8192, args: "{}", usage: { input_tokens: 90, output_tokens: 12 }, duration_ms: 350,
              });
            case "GET /fs": {
              const path = url.searchParams.get("path") ?? "C:/Samples";
              return json({ path, parent: path === "C:/Samples" ? "" : "C:/Samples", dirs: path === "C:/Samples" ? ["atlas", "empty"] : [], sep: "/" });
            }
            case "POST /projects": {
              const { name, project_dir } = await readJSON<{ name: string; project_dir: string }>(request);
              const project = makeProject(randomUUID(), name, project_dir, state.profiles[0]?.name ?? "");
              state.projects.push(project);
              return json(project);
            }
          }

          if (resource === "projects") {
            const project = state.projects.find(project => project.id === id);
            if (!project) return missing();
            const projectThreads = threads.filter(thread => thread.project_id === id);
            const isSample = id === sampleProjectId;
            const projectFindings = findings.get(id) ?? [];
            const projectPlans = plans.get(id) ?? [];
            switch (`${request.method} ${child ?? ""}`) {
              case "PUT ": {
                const edit = await readJSON<typeof project>(request);
                Object.assign(project, edit, { id });
                return json(project);
              }
              case "DELETE ":
                projectThreads.forEach(deleteThread);
                state.projects = state.projects.filter(project => project.id !== id);
                findings.delete(id);
                plans.delete(id);
                return json({ deleted: true });
              case "GET tools": return json(toolCatalog);
              case "GET kb": return json(isSample ? sampleKnowledge : emptyKnowledge);
              case "POST kb":
                if (item === "reverify") return json({ checked: isSample ? 2 : 0, fixed: 0 });
                break;
              case "GET threads": return json(projectThreads);
              case "POST threads": {
                const { kind = "static" } = await readJSON<Pick<Thread, "kind">>(request);
                return json(createThread(id, kind));
              }
              case "GET calls": {
                const threadId = url.searchParams.get("thread");
                const calls = sampleCalls.filter(call => projectThreads.some(thread => thread.id === call.thread_id) && (!threadId || call.thread_id === threadId));
                return json(calls.map(({ request: _request, response: _response, ...summary }) => summary));
              }
              case "GET assertions": {
                if (!item) return json(projectFindings);
                const finding = projectFindings.find(finding => finding.id === Number(item));
                if (finding && action === "report") {
                  response.writeHead(200, { "Content-Type": "text/markdown; charset=utf-8" });
                  return response.end(`# ${finding.title}\n\n${finding.summary}\n`);
                }
                break;
              }
              case "PUT assertions": {
                const finding = projectFindings.find(finding => finding.id === Number(item));
                if (finding && action === "status") {
                  const { status } = await readJSON<Pick<Assertion, "status">>(request);
                  Object.assign(finding, { status, updated_at: Date.now() });
                  return json(finding);
                }
                break;
              }
              case "POST assertions": {
                const finding = projectFindings.find(finding => finding.id === Number(item));
                if (!finding) return missing();
                let plan = projectPlans.find(plan => plan.assertion_id === finding.id);
                if (action === "plan" && !plan) {
                  plan = makePlan(finding, projectPlans.length + 1);
                  plans.set(id, [...projectPlans, plan]);
                }
                if (action === "plan") return json(plan);
                if (action === "thread" && plan) {
                  return json(projectThreads.find(thread => thread.plan_id === plan.id) ?? createThread(id, "execution", plan.id));
                }
                break;
              }
              case "GET plans":
                if (!item) return json(projectPlans);
                if (action === "runs") return json([]);
                break;
              case "PUT plans": {
                const plan = projectPlans.find(plan => plan.id === Number(item));
                if (plan && action === "status") {
                  const { status, refuse_reason = "" } = await readJSON<Pick<Procedure, "status" | "refuse_reason">>(request);
                  Object.assign(plan, { status, refuse_reason });
                  return json(plan);
                }
                break;
              }
            }
          }

          if (request.method === "GET" && resource === "calls" && !empty) {
            const call = sampleCalls.find(call => call.id === Number(id) && threads.some(thread => thread.id === call.thread_id));
            if (call) return json({ call, breakdown });
          }

          if (resource === "threads") {
            const thread = threads.find(thread => thread.id === id);
            if (!thread) return missing();
            switch (`${request.method} ${child ?? ""}`) {
              case "GET events": return json(events.filter(event => event.thread_id === id));
              case "GET stream": {
                response.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
                response.write(": connected\n\n");
                const listeners = streams.get(id) ?? new Set<ServerResponse>();
                listeners.add(response);
                streams.set(id, listeners);
                const heartbeat = setInterval(() => response.write(": ping\n\n"), 20000);
                response.on("close", () => {
                  clearInterval(heartbeat);
                  listeners.delete(response);
                  if (!listeners.size) streams.delete(id);
                });
                return;
              }
              case "POST messages": {
                const { text } = await readJSON<{ text: string }>(request);
                if (!text?.trim()) return json({ error: "text is required" }, 400);
                if (runs.has(id)) return json({ error: "A mock run is already in progress." }, 409);
                const runId = randomUUID();
                const reply = "This is a simulated response from the mock API.";
                thread.updated_at = Date.now();
                if (thread.title === "New thread") thread.title = text.trim().slice(0, 60);
                state.running.push(id);
                emit(thread, runId, "user", { text });
                emit(thread, runId, "run_start", {});
                const worker = thread.kind === "static";
                runs.set(id, { id: runId, timers: [
                  setTimeout(() => {
                    if (worker) emit(thread, runId, "worker_start", { intent: "Review the sample header", profile: "Sample model" }, "worker-1");
                  }, 100),
                  setTimeout(() => emit(thread, runId, "delta", { text: reply.slice(0, 28) }), 250),
                  setTimeout(() => emit(thread, runId, "delta", { text: reply.slice(28) }), 700),
                  setTimeout(() => {
                    if (worker) emit(thread, runId, "worker_end", { reason: "completed", turns: 1, claims: [] }, "worker-1");
                    emit(thread, runId, "text", { text: reply });
                    finish(thread, "completed");
                  }, 1200),
                ] });
                return json({ ok: true });
              }
              case "POST stop": return json({ stopped: finish(thread, "cancelled") });
              case "DELETE ":
                deleteThread(thread);
                return json({ deleted: true });
            }
          }
          return missing();
        }

        void handle().catch(error => json({ error: error instanceof SyntaxError ? "Invalid JSON" : "Mock API request failed" }, error instanceof SyntaxError ? 400 : 500));
      });
    },
  };
}
