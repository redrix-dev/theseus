import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { useEffect, useRef, useState } from "react";
import { api, Profile, State } from "../api";
import { FolderPicker, ProfileEditor } from "./Settings";
import { PathfinderMark } from "../BrandMark";
import "./onboarding.css";

// First run: one model profile and one project, then straight to work.
export function Onboarding({ state, onDone }: { state: State; onDone: (wsId: string) => void | Promise<void> }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const savingRef = useRef(false);
  const [saving, setSaving] = useState(false);
  const [p, setP] = useState<Profile>(
    state.profiles[0] ? { ...state.profiles[0], original_name: state.profiles[0].name } : { name: "default", format: "openai", base_url: "", model: "" },
  );
  const [name, setName] = useState("");
  const [dir, setDir] = useState("");
  const [pack, setPack] = useState("");
  const incident = !!state.pack_views?.[pack]?.telemetry;
  const [err, setErr] = useState("");

  useEffect(() => {
    heading.current?.focus();
  }, []);

  const finish = async () => {
    if (savingRef.current) return;
    savingRef.current = true;
    setSaving(true);
    setErr("");
    try {
      if ((!p.base_url && !p.connection_id) || !p.model) throw new Error("the profile needs an endpoint and a model");
      await api.putProfiles([p, ...state.profiles.filter((x) => x.name !== p.original_name && x.name !== p.name)]);
      const ws = state.projects[0] ?? (await api.createProject(name || (incident ? "incident" : "project"), dir, pack));
      await onDone(ws.id);
    } catch (e) {
      setErr(String(e));
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  return (
    <main className="setup-view">
      <div className="setup-content">
        <header className="setup-heading">
          <PathfinderMark />
          <h1 ref={heading} tabIndex={-1}>Set up THESEUS</h1>
        </header>
        <p className="muted">
          Choose a model and a project folder. You can configure roles, tools, and budgets after setup.
        </p>
        <fieldset className="setup-fields" disabled={saving}>
        <h2>Model profile</h2>
        <ProfileEditor p={p} onChange={setP} connections={state.connections} />
        {state.projects.length === 0 && (
          <>
            <h2>Project</h2>
            <Card>
              {(state.packs ?? []).length > 1 && (
                <label className="field" style={{ marginBottom: 12 }}>
                  <span>Kind of work</span>
                  <NativeSelect value={pack} onChange={(e) => setPack(e.target.value)}>
                    {(state.packs ?? []).map((id, i) => <option key={id} value={i === 0 ? "" : id}>{state.pack_views?.[id]?.name ?? id}</option>)}
                  </NativeSelect>
                </label>
              )}
              <div className="grid2">
                <label className="field">
                  <span>Name</span>
                  <Input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder={incident ? "e.g. INC-2041 WS01 macro dropper" : "Archive reader"} />
                </label>
                {!incident && <FolderPicker value={dir} onPick={setDir} />}
              </div>
              <div className="small muted" style={{ marginTop: 8 }}>
                {incident
                  ? "An incident works from telemetry you import after setup. Agents are read-only, and runs only use model profiles you mark as running locally above."
                  : "Connects to GhidrAssistMCP at http://127.0.0.1:8080/mcp by default (Ghidra must be running with the plugin enabled, or headless with GAMCPStartServerScript)."}
              </div>
            </Card>
          </>
        )}
        </fieldset>
        <div className="setup-actions">
          <Button onClick={finish} disabled={saving}>
            {saving ? "Opening project…" : "Open project"}
          </Button>
          {err && <span className="err small" role="alert">{err}</span>}
        </div>
      </div>
    </main>
  );
}
