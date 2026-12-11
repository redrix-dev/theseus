import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { useEffect, useMemo, useState } from "react";
import { api, Catalog, fmtTokens, Project } from "../api";

type RoleKey = "lead" | "worker";

export function ToolsView({ ws, onSaved }: { ws: Project; onSaved: () => void }) {
  const [cat, setCat] = useState<Catalog | null>(null);
  const [loading, setLoading] = useState(false);
  const [lead, setLead] = useState<string[]>(ws.lead.tools);
  const [worker, setWorker] = useState<string[]>(ws.worker.tools);
  const [q, setQ] = useState("");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const load = async (refresh = false) => {
    setLoading(true);
    setError("");
    try {
      setCat(await api.tools(ws.id, refresh));
    } catch (error) {
      setError(`Couldn’t load the tool catalog. ${String(error)}`);
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => {
    load();
    setLead(ws.lead.tools);
    setWorker(ws.worker.tools);
  }, [ws.id]);

  const size = useMemo(() => new Map((cat?.tools ?? []).map((t) => [t.name, Math.ceil(t.schema_chars / 4)])), [cat]);
  const cost = (names: string[]) => names.reduce((a, n) => a + (size.get(n) ?? 0), 0);
  const missing = (names: string[]) => (cat ? names.filter((n) => !size.has(n)) : []);
  const dirty = lead.join() !== ws.lead.tools.join() || worker.join() !== ws.worker.tools.join();

  const toggle = (role: RoleKey, name: string) => {
    const [list, set] = role === "lead" ? [lead, setLead] : [worker, setWorker];
    set(list.includes(name) ? list.filter((n) => n !== name) : [...list, name]);
  };

  const save = async () => {
    setSaving(true);
    setError("");
    setMsg("");
    try {
      await api.putProject({ ...ws, lead: { ...ws.lead, tools: lead }, worker: { ...ws.worker, tools: worker } });
      setMsg("Allowlists saved");
      onSaved();
    } catch (error) {
      setError(`Couldn’t save the allowlists. ${String(error)}`);
    } finally {
      setSaving(false);
    }
  };

  const groups = useMemo(() => {
    const g = new Map<string, Catalog["tools"]>();
    const needle = q.trim().toLowerCase();
    for (const t of cat?.tools ?? []) {
      if (needle && !t.name.toLowerCase().includes(needle) && !t.description.toLowerCase().includes(needle)) continue;
      g.set(t.source, [...(g.get(t.source) ?? []), t]);
    }
    return [...g.entries()];
  }, [cat, q]);

  return (
    <div className="view tools-view">
      <div className="pad">
        <Card>
          <div className="row">
            <div>
              <b>Lead</b> sends {lead.length} tools ≈ {fmtTokens(cost(lead))} tokens per call ·{" "}
              <b>Worker</b> sends {worker.length} ≈ {fmtTokens(cost(worker))}
            </div>
            <span className="spacer" />
            <span className="muted small" role="status">{saving ? "Saving allowlists…" : dirty ? "Unsaved changes" : msg || "No unsaved changes"}</span>
            <Button variant="outline" onClick={() => load(true)} disabled={loading}>
              {loading ? "Loading…" : "Refresh from MCP"}
            </Button>
            <Button disabled={!dirty || saving} onClick={save}>
              Save allowlists
            </Button>
          </div>
          {error && <p className="err small" role="alert">{error}</p>}
          <div className="small muted" style={{ marginTop: 6 }}>
            Checked tools are available to that role. Each tool adds its schema to every model call.
          </div>
          {Object.entries(cat?.errors ?? {}).map(([srv, e]) => (
            <div key={srv} className="err small" style={{ marginTop: 6 }}>
              MCP {srv}: {e}
            </div>
          ))}
          {[...missing(lead).map((n) => ["lead", n]), ...missing(worker).map((n) => ["worker", n])].map(([r, n]) => (
            <div key={r + n} className="small" style={{ color: "var(--inferred)", marginTop: 4 }}>
              {r} allowlists <span className="mono">{n}</span>, which no connected server offers
            </div>
          ))}
        </Card>

        <div className="row" style={{ marginBottom: 10 }}>
          <Input type="search" aria-label="Filter tools" placeholder="Filter tools" value={q} onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 260 }} />
          <Button variant="outline" size="sm" onClick={() => setWorker(lead.filter((n) => n !== "dispatch_worker" && n !== "kb_open_question" && n !== "kb_prove_question"))}>
            Copy eligible lead tools to worker
          </Button>
        </div>

        {groups.map(([source, tools]) => (
          <Card key={source} style={{ padding: 0 }}>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead style={{ width: 54 }}>Lead</TableHead>
                  <TableHead style={{ width: 62 }}>Worker</TableHead>
                  <TableHead>{source}</TableHead>
                  <TableHead style={{ width: 70 }}>tokens</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {tools.map((t) => (
                  <TableRow key={t.name}>
                    <TableCell>
                      <Checkbox aria-label={`Allow lead to use ${t.name}`} checked={lead.includes(t.name)} onCheckedChange={() => toggle("lead", t.name)} />
                    </TableCell>
                    <TableCell>
                      <Checkbox
                        aria-label={`Allow worker to use ${t.name}`}
                        disabled={t.lead_only}
                        checked={worker.includes(t.name)}
                        onCheckedChange={() => toggle("worker", t.name)}
                      />
                    </TableCell>
                    <TableCell>
                      <span className="mono">{t.name.replace(/^mcp__[^_]+__/, "")}</span>{" "}
                      <Badge className="plain">{t.read_only ? "Read only" : "Writes data"}</Badge>
                      <div className="small muted" style={{ maxWidth: 720 }}>
                        {t.description.split("\n")[0].slice(0, 220)}
                      </div>
                    </TableCell>
                    <TableCell className="small muted">{fmtTokens(Math.ceil(t.schema_chars / 4))}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Card>
        ))}
        {cat && !loading && groups.length === 0 && <p className="muted" role="status">
          {q.trim() ? "No tools match your filter." : "No tools are available. Refresh the catalog or check the project’s tool servers."}
        </p>}
      </div>
    </div>
  );
}
