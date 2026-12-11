// Scripted UI capture over the Chrome DevTools Protocol, for screens a static
// screenshot cannot reach (the entrance screen gates the workspace, and most
// incident states only exist after clicks). No dependencies: Node 22+ has
// fetch and WebSocket.
//
//   CHROME=<path to chrome or chromium> node web/scripts/ui-capture.mjs steps.json <outdir>
//
// steps: [{nav:url} | {js:code} | {wait:ms} | {size:[w,h]} | {shot:name, full?:true}]
// `js` runs as an async function body with helpers: sleep, btn, click(text),
// setv(el, value) (fires React's input/change), field(labelText, root?),
// nav(sidebarText), text(selector). A returned value is printed. Console errors,
// exceptions and CSP violations are printed at the end.
//
// Use a throwaway server (-data/-inbox in a temp folder, -demo) and set
// localStorage "ws" to the project id, then click "Resume" to pass the entrance.
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const [stepsFile, out] = process.argv.slice(2);
const exe = process.env.CHROME;
if (!stepsFile || !out || !exe) {
  console.error("usage: CHROME=<chrome path> node ui-capture.mjs <steps.json> <outdir>");
  process.exit(2);
}
const steps = JSON.parse(readFileSync(stepsFile, "utf8"));
mkdirSync(out, { recursive: true });
const port = Number(process.env.CDP_PORT || 9333);
const chrome = spawn(exe,
  ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${join(out, "profile")}`, "--no-first-run", "--disable-gpu", "--hide-scrollbars", "about:blank"], { stdio: "ignore" });
const sleep = ms => new Promise(r => setTimeout(r, ms));
let target;
for (let i = 0; i < 50 && !target; i++) {
  await sleep(200);
  try { target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(t => t.type === "page"); } catch {}
}
if (!target) { chrome.kill(); console.error(`no DevTools target on port ${port}: is ${exe} a Chromium build that honours --headless=new?`); process.exit(1); }
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise(r => ws.addEventListener("open", r));
let id = 0; const pending = new Map(); const logs = [];
ws.addEventListener("message", ev => {
  const m = JSON.parse(ev.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
  if (m.method === "Runtime.consoleAPICalled" && ["error", "warning"].includes(m.params.type)) logs.push(`${m.params.type}: ${m.params.args.map(a => a.value ?? a.description).join(" ")}`);
  if (m.method === "Runtime.exceptionThrown") logs.push(`exception: ${m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text}`);
  if (m.method === "Log.entryAdded" && m.params.entry.level !== "verbose") logs.push(`log ${m.params.entry.level}: ${m.params.entry.text}`);
});
const send = (method, params = {}) => new Promise(r => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
const metrics = (w, h) => send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: 1, mobile: w < 800 });
await send("Page.enable"); await send("Runtime.enable"); await send("Log.enable");
let size = [1440, 900];
await metrics(...size);
const helpers = `const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const btn=(t,root=document)=>[...root.querySelectorAll('button,a')].find(b=>b.textContent.trim()===t);
const click=async(t,root)=>{const b=btn(t,root); if(!b) throw new Error('no button '+t); b.click(); await sleep(700);};
const setv=(el,v)=>{if(!el) throw new Error('no field'); const p=Object.getPrototypeOf(el); Object.getOwnPropertyDescriptor(p,'value').set.call(el,v); el.dispatchEvent(new Event('input',{bubbles:true})); el.dispatchEvent(new Event('change',{bubbles:true}));};
const field=(t,root=document)=>[...root.querySelectorAll('label')].find(l=>l.textContent.trim().startsWith(t))?.querySelector('input,textarea,select');
const nav=async t=>{[...document.querySelectorAll('button.destination')].find(b=>b.textContent.includes(t)).click(); await sleep(1200);};
const text=sel=>[...document.querySelectorAll(sel)].map(e=>e.textContent.trim().replace(/\\s+/g,' '));`;
for (const s of steps) {
  if (s.size) { size = s.size; await metrics(...size); await sleep(300); }
  if (s.nav) { await send("Page.navigate", { url: s.nav }); await sleep(1500); }
  if (s.js) {
    const r = await send("Runtime.evaluate", { expression: `(async()=>{${helpers}\n${s.js}})()`, awaitPromise: true, returnByValue: true });
    const v = r.result?.result?.value ?? r.result?.exceptionDetails?.exception?.description;
    if (v !== undefined) console.log(`js: ${typeof v === "string" ? v : JSON.stringify(v)}`);
  }
  if (s.wait) await sleep(s.wait);
  if (s.shot) {
    if (s.full) {
      // The workspace scrolls inside .view, so a full-page capture grows the viewport to fit it.
      const m = await send("Runtime.evaluate", { expression: "document.querySelector('.view')?.scrollHeight||0", returnByValue: true });
      await metrics(size[0], Math.min(6000, Math.max(size[1], m.result.result.value + 120)));
      await sleep(400);
    }
    const r = await send("Page.captureScreenshot", { format: "png" });
    writeFileSync(join(out, `${s.shot}.png`), Buffer.from(r.result.data, "base64"));
    console.log(`shot: ${s.shot}.png`);
    if (s.full) { await metrics(...size); await sleep(200); }
  }
}
console.log(logs.length ? logs.join("\n") : "console: no errors or warnings");
ws.close(); chrome.kill();
process.exit(0);
