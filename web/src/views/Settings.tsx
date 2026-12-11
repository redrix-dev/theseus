import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ConfirmAction } from "@/components/confirm-action";
import { Textarea } from "@/components/ui/textarea";
import { useEffect, useId, useRef, useState } from "react";
import { api, Declarations, MCPServer, ProbeResult, Profile, ProviderConnection, Role, State, Project } from "../api";
import { InferenceAuthorization, InferencePill } from "./InferenceAuthorization";
import "./settings.css";

const num = (v: string) => (v === "" ? 0 : Number(v));

export function FolderPicker({ value, onPick, label = "Project folder" }: {
  value: string; onPick: (p: string) => void; label?: string;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [dir, setDir] = useState<{ path: string; parent: string; dirs: string[]; sep: string } | null>(null);
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);
  const pathHeading = useRef<HTMLDivElement>(null);
  const browseButton = useRef<HTMLButtonElement>(null);
  const request = useRef(0);
  async function go(p?: string) {
    const generation = ++request.current;
    setLoading(true);
    setErr("");
    try {
      const directory = await api.listDir(p);
      if (generation !== request.current) return;
      setDir(directory);
      requestAnimationFrame(() => pathHeading.current?.focus());
    } catch (error) {
      if (generation === request.current) setErr(String(error));
    } finally {
      if (generation === request.current) setLoading(false);
    }
  }
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div className="row" style={{ flexWrap: "nowrap" }}>
        <Input id={id} type="text" value={value} onChange={(e) => onPick(e.target.value)} placeholder="Enter a folder path" />
        <Button variant="outline"
          type="button"
          ref={browseButton}
          aria-label={`Browse ${label.toLowerCase()}`}
          aria-expanded={open}
          onClick={() => {
            setOpen(!open);
            if (!open) go(value || undefined);
            else request.current++;
          }}
        >
          Browse
        </Button>
      </div>
      {open && loading && <p className="muted small" role="status">Loading folders…</p>}
      {open && dir && (
        <div className="picker" role="group" aria-label="Browse folders">
          <div className="mono small picker-path" tabIndex={-1} ref={pathHeading}>
            {dir.path}
          </div>
          {dir.parent && <Button variant="plain" type="button" className="picker-folder" disabled={loading} onClick={() => go(dir.parent)}>Parent folder</Button>}
          {dir.dirs.map((d) => {
            const full = dir.path.endsWith(dir.sep) ? dir.path + d : dir.path + dir.sep + d;
            return (
              <Button variant="plain" type="button" className="picker-folder" key={d} onClick={() => go(full)} onDoubleClick={() => onPick(full)}>
                {d}
              </Button>
            );
          })}
          <div style={{ position: "sticky", bottom: 0, background: "var(--panel)", borderTop: "1px solid var(--border)" }}>
            <Button size="sm" type="button" disabled={loading || !!err}
              onClick={() => { onPick(dir.path); setOpen(false); browseButton.current?.focus(); }}>
              Use this folder
            </Button>
          </div>
        </div>
      )}
      {open && err && <span className="err small" role="alert">{err}</span>}
    </div>
  );
}

const verdictLabel: Record<ProbeResult["verdict"], string> = {
  native: "tool calls work",
  recovered: "calls written as text",
  in_reasoning: "call only in reasoning",
  truncated: "ran out of tokens",
  no_call: "no tool call",
  error: "endpoint error",
};

function ProbeBadge({ r }: { r: ProbeResult }) {
  const cls = r.verdict === "native" && r.ok ? "observed" : r.ok ? "inferred" : "err";
  return (
    <div className="small" style={{ marginTop: 8, display: "grid", gap: 6 }}>
      <div>
        <Badge className={`${cls}`}>
          {verdictLabel[r.verdict] ?? r.verdict}
          {r.ok ? " ✓" : ""}
        </Badge>{" "}
        {r.detail}
      </div>
      <div className="muted">
        {(r.duration_ms / 1000).toFixed(1)} s · stop: {r.stop_reason || "—"} · {r.usage?.output_tokens ?? 0} of{" "}
        {r.max_tokens} output tokens{r.thinking_chars > 0 ? ` · reasoning ${r.thinking_chars} chars` : ""}
      </div>
      {r.args && (
        <div>
          <div className="muted">arguments</div>
          <pre className="mono">{r.args}</pre>
        </div>
      )}
      {r.text && (
        <div>
          <div className="muted">reply</div>
          <pre>{r.text}</pre>
        </div>
      )}
      {r.thinking && (
        <details>
          <summary className="muted">reasoning</summary>
          <pre className="muted">{r.thinking}</pre>
        </details>
      )}
    </div>
  );
}

export function ProfileEditor({ p, onChange, onRemove, connections = [], savedConnections = connections }: {
  p: Profile;
  onChange: (p: Profile) => void;
  onRemove?: () => void;
  connections?: ProviderConnection[];
  savedConnections?: ProviderConnection[];
}) {
  const [probe, setProbe] = useState<ProbeResult | null>(null);
  const [probeError, setProbeError] = useState("");
  const [probing, setProbing] = useState(false);
  const connection = connections.find((c) => c.id === p.connection_id);
  const savedConnection = savedConnections.find((c) => c.id === p.connection_id);
  const pendingConnection = !!p.connection_id && (!savedConnection || !connection ||
    connection.base_url !== savedConnection.base_url || !!connection.api_key || !!connection.from_profile || !!connection.clear_key);
  const set = (patch: Partial<Profile>) => {
    setProbe(null);
    setProbeError("");
    onChange({ ...p, ...patch });
  };
  return (
    <Card>
      <div className="grid3">
        <label className="field">
          <span>Name</span>
          <Input type="text" value={p.name} onChange={(e) => set({ name: e.target.value })} />
        </label>
        <label className="field">
          <span>Wire format</span>
          <NativeSelect value={p.format} onChange={(e) => set({ format: e.target.value as Profile["format"] })}>
            <option value="openai">OpenAI chat completions</option>
            <option value="openai-responses">OpenAI responses</option>
            <option value="anthropic">Anthropic messages</option>
          </NativeSelect>
        </label>
        <label className="field">
          <span>Model</span>
          <Input type="text" value={p.model} onChange={(e) => set({ model: e.target.value })} placeholder="deepseek-chat" />
        </label>
        {connections.length > 0 && (
          <label className="field settings-wide-field">
            <span>Provider connection</span>
            <NativeSelect value={p.connection_id ?? ""} onChange={(e) => {
              set({ connection_id: e.target.value, base_url: p.base_url || connection?.base_url || "" });
            }}>
              <option value="">Standalone endpoint</option>
              {connections.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
            </NativeSelect>
          </label>
        )}
        {connection ? (
          <div className="field settings-wide-field">
            <span>Endpoint</span>
            <div className="mono">{connection.base_url || "Set the URL in Provider connections"}</div>
          </div>
        ) : (
          <>
        <label className="field settings-wide-field">
          <span>Base URL</span>
          <Input type="text" value={p.base_url} onChange={(e) => set({ base_url: e.target.value })} placeholder="https://api.deepseek.com/v1" />
        </label>
        <label className="field">
          <span>API key {p.has_key && !p.api_key ? "(stored — leave blank to keep)" : ""}</span>
          <Input type="password" value={p.api_key ?? ""} onChange={(e) => set({ api_key: e.target.value, clear_key: false })} autoComplete="off" />
        </label>
          </>
        )}
      </div>
      <label className="field settings-locality">
        <span>Where this model runs</span>
        <NativeSelect value={p.locality ?? ""} onChange={(e) => set({ locality: e.target.value as Profile["locality"] })}>
          <option value="">Unknown: not declared (refused by every inference policy)</option>
          <option value="local">Local device: this THESEUS host (endpoint must be localhost)</option>
          <option value="self_hosted">Self-hosted: infrastructure you control, off this host</option>
          <option value="external">External provider: a third party's service</option>
        </NativeSelect>
        <span className="small muted">Your declaration; never guessed from the model or provider name. Only "local device" is checked, against the endpoint's address. Self-hosted and external profiles receive a project's data only after that project authorizes them (Settings › Inference).</span>
      </label>
      <details className="settings-advanced">
        <summary>Retention and compliance declarations</summary>
        <p className="small muted">Shown as operator declarations wherever they appear. THESEUS cannot verify a provider's retention, training use or region. Changing any of them ends existing authorizations of this profile until they are renewed.</p>
        <div className="grid3">
          <label className="field">
            <span>Retention</span>
            <NativeSelect value={p.declarations?.retention ?? ""} onChange={(e) => set({ declarations: { ...p.declarations, retention: e.target.value as Declarations["retention"] } })}>
              <option value="">Unspecified</option>
              <option value="zero">Zero data retention</option>
              <option value="limited">Limited retention</option>
              <option value="standard">Standard provider retention</option>
              <option value="contractual">Custom contractual arrangement</option>
            </NativeSelect>
          </label>
          <label className="field">
            <span>Retention period (days)</span>
            <Input type="number" min={0} value={p.declarations?.retention_days || ""} onChange={(e) => set({ declarations: { ...p.declarations, retention_days: num(e.target.value) } })} />
          </label>
          <label className="field">
            <span>Used for training</span>
            <NativeSelect value={p.declarations?.training_use ?? ""} onChange={(e) => set({ declarations: { ...p.declarations, training_use: e.target.value as Declarations["training_use"] } })}>
              <option value="">Unspecified</option>
              <option value="no">No (declared)</option>
              <option value="yes">Yes (declared)</option>
            </NativeSelect>
          </label>
          <label className="field">
            <span>Processing region</span>
            <Input type="text" value={p.declarations?.region ?? ""} placeholder="e.g. EU (Frankfurt)" onChange={(e) => set({ declarations: { ...p.declarations, region: e.target.value } })} />
          </label>
          <label className="field">
            <span>Contract or approval reference</span>
            <Input type="text" value={p.declarations?.approval_ref ?? ""} onChange={(e) => set({ declarations: { ...p.declarations, approval_ref: e.target.value } })} />
          </label>
          <label className="field">
            <span>Account or organization</span>
            <Input type="text" value={p.declarations?.account ?? ""} onChange={(e) => set({ declarations: { ...p.declarations, account: e.target.value } })} />
          </label>
          <label className="field">
            <span>Review by</span>
            <Input type="date" value={p.declarations?.review_by ?? ""} onChange={(e) => set({ declarations: { ...p.declarations, review_by: e.target.value } })} />
          </label>
        </div>
        <label className="field">
          <span>Notes</span>
          <Textarea rows={2} value={p.declarations?.notes ?? ""} onChange={(e) => set({ declarations: { ...p.declarations, notes: e.target.value } })} />
        </label>
        <p className="small muted">After the review date, the profile is refused until the date is updated and the authorization renewed.</p>
      </details>
      <details className="settings-advanced">
        <summary>Model tuning, pricing and request options</summary>
        <div className="grid3">
        <label className="field">
          <span>Context window (tokens)</span>
          <Input type="number" value={p.context_window || ""} placeholder="128000" onChange={(e) => set({ context_window: num(e.target.value) })} />
        </label>
        <label className="field">
          <span>Max output tokens per call</span>
          <Input type="number" value={p.max_tokens || ""} placeholder="provider default" onChange={(e) => set({ max_tokens: num(e.target.value) })} />
        </label>
        <label className="field">
          <span>Temperature</span>
          <Input
            type="number"
            step="0.1"
            value={p.temperature ?? ""}
            placeholder="provider default"
            onChange={(e) => set({ temperature: e.target.value === "" ? null : Number(e.target.value) })}
          />
        </label>
        <label className="field">
          <span>Reasoning effort</span>
          <NativeSelect value={p.reasoning_effort ?? ""} onChange={(e) => set({ reasoning_effort: e.target.value })}>
            <option value="">provider default</option>
            <option value="low">low</option>
            <option value="medium">medium</option>
            <option value="high">high</option>
          </NativeSelect>
        </label>
        <label className="field">
          <span>Thinking</span>
          <NativeSelect value={p.thinking ?? ""} onChange={(e) => set({ thinking: e.target.value })}>
            <option value="">provider default</option>
            <option value="enabled">enabled</option>
            <option value="disabled">disabled</option>
          </NativeSelect>
        </label>
        <label className="field">
          <span>Output-cap field</span>
          <NativeSelect value={p.max_tokens_field ?? ""} onChange={(e) => set({ max_tokens_field: e.target.value })}>
            <option value="">max_tokens</option>
            <option value="max_completion_tokens">max_completion_tokens (OpenAI reasoning models)</option>
          </NativeSelect>
        </label>
        <label className="field">
          <span>Input price $/M tokens</span>
          <Input type="number" step="0.01" value={p.input_price || ""} onChange={(e) => set({ input_price: num(e.target.value) })} />
        </label>
        <label className="field">
          <span>Cache-read price $/M (empty = same as input)</span>
          <Input type="number" step="0.01" value={p.cache_read_price || ""} onChange={(e) => set({ cache_read_price: num(e.target.value) })} />
        </label>
        <label className="field">
          <span>Output price $/M tokens</span>
          <Input type="number" step="0.01" value={p.output_price || ""} onChange={(e) => set({ output_price: num(e.target.value) })} />
        </label>
        <label className="field">
          <span>Session header (OpenCode Go: x-opencode-session)</span>
          <Input type="text" value={p.session_header ?? ""} placeholder="none" onChange={(e) => set({ session_header: e.target.value.trim() })} />
        </label>
        <label className="field settings-wide-field">
          <span>Extra headers, one per line as Name: value</span>
          <Textarea
            rows={2}
            defaultValue={Object.entries(p.headers ?? {}).map(([k, v]) => `${k}: ${v}`).join("\n")}
            onBlur={(e) => {
              const h: Record<string, string> = {};
              for (const line of e.target.value.split("\n")) {
                const i = line.indexOf(":");
                if (i > 0) h[line.slice(0, i).trim()] = line.slice(i + 1).trim();
              }
              set({ headers: h });
            }}
          />
        </label>
        <label className="field">
          <span>Retries on 429/5xx</span>
          <Input type="number" value={p.max_retries || ""} placeholder="3" onChange={(e) => set({ max_retries: num(e.target.value) })} />
        </label>
      </div>
      <div className="row" style={{ marginTop: 10 }}>
        <label className="check">
          <Checkbox checked={p.recover_text_calls !== false} onCheckedChange={checked => set({ recover_text_calls: checked })} />
          Recover tool calls written as text
        </label>
        <label className="check">
          <Checkbox checked={!!p.non_streaming} onCheckedChange={checked => set({ non_streaming: checked })} />
          Non-streaming (whole replies)
        </label>
      </div>
      </details>
      <div className="row" style={{ marginTop: 10 }}>
        {pendingConnection && <span className="muted small">Save the provider connection before testing.</span>}
        <span className="spacer" />
        <Button variant="outline"
          disabled={probing || pendingConnection}
          onClick={async () => {
            setProbing(true);
            setProbeError("");
            try {
              setProbe(await api.probe(p));
            } catch (e) {
              setProbe(null);
              setProbeError(String(e));
            } finally {
              setProbing(false);
            }
          }}
        >
          {probing ? "Testing…" : "Test tool calling"}
        </Button>
        {!p.connection_id && p.has_key && (
          <Button variant="outline" size="sm" onClick={() => set({ clear_key: true, api_key: "", has_key: false })}>
            Forget key
          </Button>
        )}
        {onRemove && (
          <Button variant="destructive" size="sm" onClick={onRemove}>
            Remove
          </Button>
        )}
      </div>
      {probeError && <div className="err small" role="status">{probeError}</div>}
      {probe && <ProbeBadge r={probe} />}
    </Card>
  );
}

function RoleEditor({ title, role, profiles, defaultPrompt, onChange, toolsNote }: { title: string; role: Role; profiles: Profile[]; defaultPrompt: string; onChange: (r: Role) => void; toolsNote?: string }) {
  const set = (patch: Partial<Role>) => onChange({ ...role, ...patch });
  return (
    <Card>
      <h3>{title}</h3>
      <div className="grid3">
        <label className="field">
          <span>Model profile</span>
          <NativeSelect value={role.profile} onChange={(e) => set({ profile: e.target.value })}>
            <option value="">(first profile)</option>
            {role.profile && !profiles.some((p) => p.name === role.profile) && (
              <option value={role.profile}>{role.profile} (missing)</option>
            )}
            {profiles.map((p) => (
              <option key={p.name} value={p.name}>
                {p.name}
              </option>
            ))}
          </NativeSelect>
        </label>
        <label className="field">
          <span>Max turns</span>
          <Input type="number" value={role.max_turns || ""} onChange={(e) => set({ max_turns: num(e.target.value) })} />
        </label>
        <label className="field">
          <span>Max minutes (0 = none)</span>
          <Input
            type="number"
            value={role.max_duration_sec ? role.max_duration_sec / 60 : ""}
            onChange={(e) => set({ max_duration_sec: Math.round(num(e.target.value) * 60) })}
          />
        </label>
        <label className="field">
          <span>Max chars per tool result</span>
          <Input type="number" value={role.max_tool_output_chars || ""} placeholder="20000" onChange={(e) => set({ max_tool_output_chars: num(e.target.value) })} />
        </label>
        <div className="field">
          <span>Tools</span>
          <span className="small">{toolsNote ?? `${role.tools.length} allowlisted — edit on the Tools tab`}</span>
        </div>
      </div>
      <label className="field" style={{ marginTop: 10 }}>
        <span className="row">
          System prompt
          <span className="spacer" />
          <Button variant="outline" size="sm" type="button" onClick={() => set({ prompt: defaultPrompt })}>
            Reset to default
          </Button>
        </span>
        <Textarea rows={10} value={role.prompt} onChange={(e) => set({ prompt: e.target.value })} />
        <span className="small muted">
          The knowledge rules (observed vs inferred, the proof rule, untrusted tool output) are appended by the harness and
          cannot be edited here; the tools enforce them.
        </span>
      </label>
    </Card>
  );
}

const sections = ["Project", "Inference", "Workflow", "Model profiles", "Provider connections"] as const;
const roles = [
  { key: "lead", label: "Lead", prompt: "lead_prompt" },
  { key: "worker", label: "Worker", prompt: "worker_prompt" },
  { key: "dynamic_role", label: "Dynamic chat", prompt: "dynamic_prompt" },
] as const;

function ConnectionEditor({ c, sources, linked, onChange, onRemove }: {
  c: ProviderConnection;
  sources: Profile[];
  linked: number;
  onChange: (c: ProviderConnection) => void;
  onRemove: () => void;
}) {
  const set = (patch: Partial<ProviderConnection>) => onChange({ ...c, ...patch });
  return (
    <Card>
      <div className="grid2">
        <label className="field">
          <span>Name</span>
          <Input type="text" value={c.name} onChange={(e) => set({ name: e.target.value })} />
        </label>
        <label className="field">
          <span>Base URL</span>
          <Input type="text" value={c.base_url} onChange={(e) => set({ base_url: e.target.value })}
            readOnly={!!c.from_profile} placeholder="https://provider.example/v1" />
        </label>
        <label className="field">
          <span>API key {c.has_key && !c.clear_key ? "(saved)" : "(optional)"}</span>
          <Input type="password" value={c.api_key ?? ""} disabled={!!c.from_profile} autoComplete="off"
            onChange={(e) => set({ api_key: e.target.value, clear_key: false })} />
        </label>
        {sources.length > 0 && (
          <label className="field">
            <span>Reuse a saved key</span>
            <NativeSelect value={c.from_profile ?? ""} onChange={(e) => {
              const source = sources.find((p) => p.name === e.target.value);
              set({ from_profile: source?.name, base_url: source?.base_url ?? c.base_url, api_key: "", clear_key: false });
            }}>
              <option value="">Choose a standalone model profile</option>
              {sources.map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
            </NativeSelect>
          </label>
        )}
      </div>
      <div className="row settings-connection-actions">
        <span className="muted small">{linked} linked {linked === 1 ? "profile" : "profiles"}</span>
        <span className="spacer" />
        {c.has_key && !c.clear_key && (
          <Button variant="outline" size="sm" onClick={() => set({ clear_key: true, api_key: "", from_profile: undefined })}>Forget key</Button>
        )}
        {c.clear_key && (
          <Button variant="outline" size="sm" onClick={() => set({ clear_key: false })}>Keep saved key</Button>
        )}
        <Button variant="destructive" size="sm" disabled={linked > 0} onClick={onRemove}>Remove connection</Button>
      </div>
    </Card>
  );
}

function packName(state: State, id: string) {
  const v = state.pack_views?.[id] ?? (id === state.pack?.id ? state.pack : undefined);
  return v ? `${v.name} (${id})` : id;
}

export function SettingsView({ state, ws, onSaved, initialSection = "Project" }: { state: State; ws: Project; onSaved: () => void; initialSection?: (typeof sections)[number] }) {
  const [profiles, setProfiles] = useState<Profile[]>(state.profiles.map((p) => ({ ...p, original_name: p.name })));
  const [connections, setConnections] = useState(state.connections);
  const [section, setSection] = useState<(typeof sections)[number]>(initialSection);
  const [roleIndex, setRoleIndex] = useState(0);
  const [profileIndex, setProfileIndex] = useState(0);
  const [connectionId, setConnectionId] = useState(state.connections[0]?.id ?? "");
  const [w, setW] = useState<Project>(ws);
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [newWs, setNewWs] = useState({ name: "", dir: "", pack: "" });

  useEffect(() => setW(ws), [ws.id]);

  const modelSettings = section === "Model profiles" || section === "Provider connections";
  const save = async () => {
    setErr("");
    setMsg("");
    setSaving(true);
    try {
      if (modelSettings) {
        const saved = await api.putModels(profiles, connections);
        const names = new Map(profiles.filter((p) => p.original_name).map((p) => [p.original_name, p.name]));
        const rename = (r: Role) => ({ ...r, profile: names.get(r.profile) ?? r.profile });
        setW((draft) => ({ ...draft, lead: rename(draft.lead), worker: rename(draft.worker), dynamic_role: rename(draft.dynamic_role) }));
        setProfiles(saved.profiles.map((p) => ({ ...p, original_name: p.name })));
        setConnections(saved.connections);
      } else {
        await api.putProject(w);
      }
      setMsg("Saved");
      await onSaved();
    } catch (e) {
      setErr(String(e));
    } finally {
      setSaving(false);
    }
  };
  const setMcp = (i: number, patch: Partial<MCPServer>) => setW({ ...w, mcp: w.mcp.map((m, j) => (j === i ? { ...m, ...patch } : m)) });
  const profile = profiles[profileIndex];
  const connection = connections.find((c) => c.id === connectionId) ?? connections[0];
  const role = roles[roleIndex];

  return (
    <div className="view settings-view">
      <div className="settings-toolbar row">
          <span className="settings-scope">{modelSettings ? "Shared across projects" : ws.name}</span>
          <span className="spacer" />
          {err && <span className="err small" role="alert">{err}</span>}
          {msg && <span className="muted small" role="status">{msg}</span>}
          {section !== "Inference" && <Button onClick={save} disabled={saving}>
            {saving ? "Saving…" : modelSettings ? "Save models and connections" : "Save project"}
          </Button>}
      </div>
      <Tabs className="settings-layout" value={section} onValueChange={value => {
        const next = sections.find(name => name === value);
        if (!next) return;
        setSection(next);
        setErr("");
        setMsg("");
      }}>
        <TabsList className="settings-nav" aria-label="Settings sections">
          {sections.map((name) => (
            <TabsTrigger key={name} value={name} disabled={saving}>{name}</TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value={section}>
        <fieldset key={section} className="settings-content" disabled={saving} onChange={() => setMsg("")}>
          <h2>{section === "Inference" ? "Inference authorization" : section}</h2>
          {section === "Inference" && <InferenceAuthorization ws={ws} onChanged={onSaved} />}
          {section === "Project" && <>
            <Card>
              <div className="grid2">
                <label className="field">
                  <span>Name</span>
                  <Input type="text" value={w.name} onChange={(e) => setW({ ...w, name: e.target.value })} />
                </label>
                <FolderPicker value={w.project_dir} onPick={(p) => setW({ ...w, project_dir: p })} />
              </div>
              <label className="field settings-prose">
                <span>Project goal</span>
                <Textarea rows={2} value={w.goal ?? ""} onChange={(e) => setW({ ...w, goal: e.target.value })}
                  placeholder="What this project is for. The lead and the planner see it on every run." />
              </label>
              <label className="field settings-prose">
                <span>Build or environment under review</span>
                <Textarea rows={2} value={w.condition ?? ""} onChange={(e) => setW({ ...w, condition: e.target.value })}
                  placeholder="Captured onto each question when it opens, and snapshotted with the pack policy on each proof." />
              </label>
              <label className="field">
                <span>Domain pack</span>
                <NativeSelect value={w.pack ?? ""} onChange={(e) => setW({ ...w, pack: e.target.value })}>
                  {(state.packs ?? []).map((id) => (
                    <option key={id} value={id}>{packName(state, id)}</option>
                  ))}
                </NativeSelect>
              </label>
              <div className="small muted">
                Sources, examination outcomes and the assessment scale come from this pack; the UI renders its labels, not its own.
              </div>
              <div className="field">
                <span>Inference</span>
                <div className="row">
                  {state.inference?.[ws.id] && <InferencePill label={state.inference[ws.id].label} tone={state.inference[ws.id].tone} />}
                  <Button size="sm" variant="outline" onClick={() => setSection("Inference")}>Review inference authorization</Button>
                </div>
              </div>
              <label className="check settings-connection-actions">
                <Checkbox checked={w.folder_write} onCheckedChange={checked => setW({ ...w, folder_write: checked })} />
                Agents may write in the project folder
              </label>
            </Card>
            <Card>
              <h3>MCP servers</h3>
              {w.mcp.map((m, i) => (
                <div key={i} className="grid3" style={{ marginBottom: 8, alignItems: "end" }}>
                  <label className="field">
                    <span>Name (tools appear as mcp__name__tool)</span>
                    <Input type="text" value={m.name} onChange={(e) => setMcp(i, { name: e.target.value })} />
                  </label>
                  <label className="field">
                    <span>Streamable HTTP URL</span>
                    <Input type="text" value={m.url} onChange={(e) => setMcp(i, { url: e.target.value })} />
                  </label>
                  <div className="row">
                    <label className="check">
                      <Checkbox checked={m.enabled} onCheckedChange={checked => setMcp(i, { enabled: checked })} />
                      enabled
                    </label>
                    <Button variant="destructive" size="sm" onClick={() => setW({ ...w, mcp: w.mcp.filter((_, j) => j !== i) })}>
                      Remove
                    </Button>
                  </div>
                </div>
              ))}
              <Button variant="outline" size="sm" onClick={() => setW({ ...w, mcp: [...w.mcp, { name: "ghidra", url: "http://127.0.0.1:8080/mcp", enabled: true }] })}>
                Add server
              </Button>
            </Card>

            <h2 style={{ marginTop: 24 }}>Manage projects</h2>
            <Card>
              <div className="grid2">
                <label className="field">
                  <span>New project name</span>
                  <Input type="text" value={newWs.name} onChange={(e) => setNewWs({ ...newWs, name: e.target.value })} />
                </label>
                <FolderPicker label="New project folder" value={newWs.dir} onPick={(d) => setNewWs({ ...newWs, dir: d })} />
                <label className="field">
                  <span>Kind of work (domain pack)</span>
                  <NativeSelect value={newWs.pack} onChange={(e) => setNewWs({ ...newWs, pack: e.target.value })}>
                    {(state.packs ?? []).map((id, i) => <option key={id} value={i === 0 ? "" : id}>{packName(state, id)}</option>)}
                  </NativeSelect>
                  {state.pack_views?.[newWs.pack]?.telemetry && <span className="small muted">An incident project: imported telemetry, read-only agents, local models only. A folder is optional.</span>}
                </label>
              </div>
              <div className="row" style={{ marginTop: 10 }}>
                <Button variant="outline"
                  onClick={async () => {
                    try {
                      await api.createProject(newWs.name, newWs.dir, newWs.pack);
                      setNewWs({ name: "", dir: "", pack: "" });
                      onSaved();
                    } catch (e) {
                      setErr(String(e));
                    }
                  }}
                >
                  Create project
                </Button>
                <span className="spacer" />
                <ConfirmAction title={`Delete ${ws.name}?`} description="This removes the project from the configuration. Its database records stay on disk."
                  action="Delete this project" onConfirm={async () => {
                    await api.deleteProject(ws.id);
                    await onSaved();
                  }} />
              </div>
            </Card>
          </>}

          {section === "Workflow" && <>
            <details className="settings-workflow-options rounded-xl border border-border bg-card px-4">
              <summary>Run limits and behavior</summary>
              <div className="grid2">
                <label className="field">
                  <span>Parallel workers (0 = lead works alone)</span>
                  <Input type="number" value={w.max_workers} onChange={(e) => setW({ ...w, max_workers: num(e.target.value) })} />
                </label>
                <label className="field">
                  <span>Budget per run, USD (0 = none; needs profile prices)</span>
                  <Input type="number" step="0.01" value={w.budget_usd || ""} onChange={(e) => setW({ ...w, budget_usd: num(e.target.value) })} />
                </label>
                <label className="field">
                  <span>Block a call after this many identical failures</span>
                  <Input type="number" value={w.repeat_fail_limit || ""} placeholder="2" onChange={(e) => setW({ ...w, repeat_fail_limit: num(e.target.value) })} />
                </label>
              </div>
              <div className="row" style={{ marginTop: 10 }}>
                <label className="check">
                  <Checkbox checked={w.frame_untrusted !== false} onCheckedChange={checked => setW({ ...w, frame_untrusted: checked })} />
                  Frame tool output as untrusted data
                </label>
                <label className="check">
                  <Checkbox checked={w.review_proofs !== false} onCheckedChange={checked => setW({ ...w, review_proofs: checked })} />
                  Independent review before a question closes (uses the lead's model)
                </label>
                <label className="check">
                  <Checkbox checked={w.micro_workers === true} onCheckedChange={checked => setW({ ...w, micro_workers: checked })} />
                  Micro workers (single-read workers for small-context models; surgical tool set, 4-turn cap)
                </label>
                <label className="check">
                  <Checkbox checked={w.planner_mode === true} onCheckedChange={checked => setW({ ...w, planner_mode: checked })} />
                  Planner split (bounded planner opens questions and authors intents; main agent proves and reports)
                </label>
              </div>
            </details>
            <label className="field settings-picker">
              <span>Workflow role</span>
              <NativeSelect value={roleIndex} onChange={(e) => setRoleIndex(Number(e.target.value))}>
                {roles.map((item, index) => <option key={item.key} value={index}>{item.label}</option>)}
              </NativeSelect>
            </label>
            <RoleEditor key={role.key} title={role.label} role={w[role.key]} profiles={state.profiles}
              defaultPrompt={state.defaults[role.prompt]}
              toolsNote={role.key === "dynamic_role" ? "Fixed tool set for chat and execution threads" : undefined}
              onChange={(r) => setW({ ...w, [role.key]: r })} />
          </>}

          {section === "Model profiles" && <>
            <div className="settings-picker row">
              {profile && (
                <label className="field">
                  <span>Model profile</span>
                  <NativeSelect value={profileIndex} onChange={(e) => setProfileIndex(Number(e.target.value))}>
                    {profiles.map((p, index) => <option key={index} value={index}>{p.name}</option>)}
                  </NativeSelect>
                </label>
              )}
              <Button variant="outline" onClick={() => {
                let n = profiles.length + 1;
                while (profiles.some((p) => p.name === `profile-${n}`)) n++;
                setProfileIndex(profiles.length);
                setProfiles([...profiles, { name: `profile-${n}`, format: "openai", base_url: "", model: "" }]);
                setMsg("");
              }}>Add model profile</Button>
            </div>
            {profile && <ProfileEditor key={profileIndex} p={profile} connections={connections} savedConnections={state.connections}
              onChange={(next) => setProfiles(profiles.map((p, index) => index === profileIndex ? next : p))}
              onRemove={() => {
                setProfiles(profiles.filter((_, index) => index !== profileIndex));
                setProfileIndex(Math.max(0, Math.min(profileIndex, profiles.length - 2)));
                setMsg("");
              }} />}
          </>}
          {section === "Provider connections" && <>
            <div className="settings-picker row">
              {connection && (
                <label className="field">
                  <span>Provider connection</span>
                  <NativeSelect value={connection.id} onChange={(e) => setConnectionId(e.target.value)}>
                    {connections.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                  </NativeSelect>
                </label>
              )}
              <Button variant="outline" onClick={() => {
                const id = crypto.randomUUID();
                setConnections([...connections, { id, name: "New provider", base_url: "" }]);
                setConnectionId(id);
                setMsg("");
              }}>Add connection</Button>
            </div>
            {connection ? <ConnectionEditor key={connection.id} c={connection}
              sources={state.profiles.filter((p) => p.has_key && !p.connection_id)}
              linked={profiles.filter((p) => p.connection_id === connection.id).length}
              onChange={(next) => setConnections(connections.map((c) => c.id === next.id ? next : c))}
              onRemove={() => { setConnections(connections.filter((c) => c.id !== connection.id)); setMsg(""); }} />
              : <p className="muted">Create a connection to share one endpoint and API key across model profiles.</p>}
          </>}
        </fieldset>
        </TabsContent>
      </Tabs>
    </div>
  );
}
