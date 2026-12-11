import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { useState } from "react";

const screens = ["Thread", "Knowledge", "Components"] as const;
type Screen = (typeof screens)[number];
const threads = ["Map the sample file header", "Review parser notes", "Document the sample format"];

function Sidebar({ thread, onSelect }: { thread: string; onSelect: (title: string) => void }) {
  return (
    <aside className="sidebar">
      <div className="sidebar-head">
        <div className="brand">
          <svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true" className="brand-mark">
            <path d="M12 2 21 7v10l-9 5-9-5V7l9-5Z" fill="none" stroke="currentColor" strokeWidth="1.7" />
            <path d="M12 7.2 16.2 9.6v4.8L12 16.8 7.8 14.4V9.6Z" fill="currentColor" />
          </svg>
          <div className="wordmark">
            <span className="wordmark-text">THESEUS</span>
            <span className="wordmark-tag">receipts-grade RE</span>
          </div>
        </div>
        <label className="field"><span>Project</span><NativeSelect><option>Sample file format</option></NativeSelect></label>
        <div className="stat-strip">
          {[["1", "open"], ["8/9", "verified"], ["5", "examined"], ["0", "findings"]].map(([value, label]) => (
            <div className="stat" key={label}>
              <span className="stat-num">{value}</span>
              <span className="stat-label">{label}</span>
            </div>
          ))}
        </div>
        <Button className="w-full" onClick={() => onSelect("New thread")}>+ New thread</Button>
        <Button variant="outline" className="w-full" onClick={() => onSelect("New chat")}>+ Dynamic chat</Button>
      </div>
      <div className="thread-list">
        {[...new Set([...threads, thread])].map((title) => (
          <Button variant="plain" key={title} className={`thread-item lab-thread ${title === thread ? "active" : ""}`}
            aria-pressed={title === thread} onClick={() => onSelect(title)}>{title}</Button>
        ))}
      </div>
    </aside>
  );
}

function Thread({ title }: { title: string }) {
  const [message, setMessage] = useState("");
  const [sent, setSent] = useState<string[]>([]);
  return (
    <>
      <div className="run-strip"><b>{title}</b><span className="spacer" /><Badge className="plain">Sample thread</Badge></div>
      <div className="view">
        <div className="timeline">
          {threads.includes(title) && (
            <>
              <div className="msg-user">{title} and save the relevant offsets.</div>
              <div className="msg-text">
                <div className="agent-label">Main agent</div>
                <div className="md"><p>The sample begins with a four-byte signature. The next field, at <code>0x04</code>, stores the format version.</p></div>
              </div>
              <details className="tool" open>
                <summary><span className="name">read_sample</span><span className="spacer" /><Badge className="observed">observed</Badge></summary>
                <div className="body"><pre>0000  44 45 43 4B  01 00 00 00  DECK....</pre></div>
              </details>
              <div className="run-end">Completed · 3 turns</div>
            </>
          )}
          {sent.map((text, index) => <div className="msg-user msg-user-text" key={index}>{text}</div>)}
        </div>
      </div>
      <form className="composer" onSubmit={(event) => {
        event.preventDefault();
        if (!message.trim()) return;
        setSent([...sent, message.trim()]);
        setMessage("");
      }}>
        <Textarea aria-label="Sample message" value={message} onChange={(event) => setMessage(event.target.value)}
          placeholder="Write a sample message…" rows={2} />
        <div className="row"><span className="muted small">Preview only</span><span className="spacer" />
          <Button type="submit" disabled={!message.trim()}>Send</Button>
        </div>
      </form>
    </>
  );
}

function Knowledge() {
  return (
    <div className="view"><div className="pad">
      <h2>Knowledge</h2>
      <Card>
        <h3>Questions</h3>
        <div className="case-title"><b>Inspect the sample header</b></div>
        <p className="row"><Badge className="proven">proven</Badge> Identify the file signature</p>
        <p className="row"><Badge className="open">open</Badge> Document optional fields</p>
      </Card>
      <Card>
        <h3>Claims</h3>
        <table>
          <thead><tr><th>Offset</th><th>Confidence</th><th>Statement</th></tr></thead>
          <tbody>
            <tr><td><code>0x00</code></td><td><Badge className="observed">observed</Badge></td><td>The header starts with DECK.</td></tr>
            <tr><td><code>0x04</code></td><td><Badge className="inferred">inferred</Badge></td><td>The version is a 32-bit field.</td></tr>
          </tbody>
        </table>
      </Card>
    </div></div>
  );
}

function Components() {
  return (
    <div className="view"><div className="pad">
      <h2>Components</h2>
      <Card>
        <h3>Buttons</h3>
        <div className="row">
          <Button>Primary</Button><Button variant="outline">Secondary</Button>
          <Button variant="destructive">Danger</Button><Button variant="outline" disabled>Disabled</Button>
        </div>
      </Card>
      <Card>
        <h3>Fields</h3>
        <div className="grid2">
          <label className="field"><span>Project name</span><Input type="text" defaultValue="Sample file format" /></label>
          <label className="field"><span>Profile</span><NativeSelect><option>Local</option><option>Review</option></NativeSelect></label>
        </div>
        <p><label className="check"><Checkbox defaultChecked /> Include sample notes</label></p>
      </Card>
      <Card>
        <h3>Status badges</h3>
        <div className="row">
          <Badge className="observed">observed</Badge><Badge className="inferred">inferred</Badge>
          <Badge className="open">open</Badge><Badge className="worker">worker</Badge>
          <Badge className="err">error</Badge>
        </div>
      </Card>
    </div></div>
  );
}

export function Preview() {
  const [screen, setScreen] = useState<Screen>("Thread");
  const [thread, setThread] = useState(threads[0]);
  return (
    <section className="app lab-preview" aria-label="THESEUS preview">
      <Sidebar thread={thread} onSelect={(title) => { setThread(title); setScreen("Thread"); }} />
      <main className="main">
        <nav className="tabs" aria-label="Preview screens">
          {screens.map((name) => (
            <Button variant="plain" className={`tab ${name === screen ? "active" : ""}`} aria-pressed={name === screen}
              key={name} onClick={() => setScreen(name)}>{name}</Button>
          ))}
        </nav>
        {screen === "Thread" && <Thread key={thread} title={thread} />}
        {screen === "Knowledge" && <Knowledge />}
        {screen === "Components" && <Components />}
      </main>
    </section>
  );
}
