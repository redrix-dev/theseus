import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "../theme.css";
import "../styles.css";
import "./lab.css";
import { Preview } from "./Preview";
import { Investigation } from "./Investigation";
import { base, colors, defaults, Draft, fonts, restoreDraft, storageKey, themeCSS } from "./theme";

function Choices<T extends string>({ label, value, options, onChange }: {
  label: string;
  value: T;
  options: ReadonlyArray<readonly [T, string]>;
  onChange: (value: T) => void;
}) {
  return (
    <label className="lab-field">
      <span>{label}</span>
      <select value={value} onChange={(event) => {
        const option = options.find(([key]) => key === event.target.value);
        if (option) onChange(option[0]);
      }}>
        {options.map(([key, text]) => <option value={key} key={key}>{text}</option>)}
      </select>
    </label>
  );
}

function download(draft: Draft) {
  const url = URL.createObjectURL(new Blob([themeCSS(draft)], { type: "text/css" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `theseus-${draft.mode}.css`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const fontOptions = (Object.keys(fonts) as Draft["font"][]).map(
  (font) => [font, fonts[font][0]] as const,
);

function DesignLab() {
  const [draft, setDraft] = useState(restoreDraft);
  const [reference, setReference] = useState(false);
  const [saved, setSaved] = useState(true);
  const mode = draft.mode;
  useEffect(() => {
    try {
      localStorage.setItem(storageKey, JSON.stringify(draft));
    } catch {
      setSaved(false);
    }
  }, [draft]);

  function update(changes: Partial<Draft>) {
    setDraft((current) => ({ ...current, ...changes }));
    setReference(false);
  }

  return (
    <div className="lab">
      <style>{themeCSS(reference ? { ...defaults, mode } : draft, true)}</style>
      <header className="lab-header">
        <div><div className="lab-brand">THESEUS</div><h1>Design Lab</h1></div>
        <div className="lab-actions">
          <a href="?prototype=investigation">Investigation prototype</a>
          <button onClick={() => update({ ...defaults, mode })}>Reset draft</button>
          <button className="lab-export" onClick={() => download(draft)}>Download CSS <span aria-hidden="true">↓</span></button>
        </div>
      </header>
      <div className="lab-layout">
        <aside className="lab-controls" aria-label="Design controls">
          <section>
            <h2>Palette</h2>
            <Choices<Draft["mode"]> label="Theme" value={mode} options={[["light", "Light"], ["dark", "Dark"]]}
              onChange={(mode) => update({ mode })} />
            <div className="lab-swatches">
              {(Object.keys(colors) as (keyof typeof colors)[]).map((token) => {
                const value = draft.palette[mode][token] ?? base[mode]["--" + token];
                return (
                  <label key={token} className="lab-swatch">
                    <span>{colors[token]}</span>
                    <span><code aria-hidden="true">{value}</code>
                      <input type="color" value={value} onChange={(event) => update({
                        palette: { ...draft.palette, [mode]: { ...draft.palette[mode], [token]: event.target.value } },
                      })} />
                    </span>
                  </label>
                );
              })}
            </div>
          </section>
          <section>
            <h2>Typography &amp; spacing</h2>
            <Choices label="Font family" value={draft.font} options={fontOptions} onChange={(font) => update({ font })} />
            <Choices<Draft["density"]> label="Density" value={draft.density}
              options={[["compact", "Compact"], ["current", "Current"], ["relaxed", "Relaxed"]]}
              onChange={(density) => update({ density })} />
          </section>
          <section>
            <h2>Components</h2>
            <Choices<Draft["button"]> label="Primary button" value={draft.button}
              options={[["solid", "Solid"], ["outline", "Outline"], ["soft", "Tinted"]]}
              onChange={(button) => update({ button })} />
            <Choices<Draft["card"]> label="Card elevation" value={draft.card}
              options={[["current", "Current"], ["flat", "Flat"], ["raised", "Raised"]]}
              onChange={(card) => update({ card })} />
            <label className="lab-field"><span>Corner radius <output>{draft.radius} px</output></span>
              <input type="range" min="0" max="24" value={draft.radius}
                onChange={(event) => update({ radius: event.target.valueAsNumber })} />
            </label>
          </section>
          <p className="lab-storage">{saved ? "Draft saved in this browser." : "Browser storage is unavailable."}</p>
        </aside>
        <div className="lab-stage">
          <div className="lab-stage-bar">
            <div><h2>Live preview</h2><span>Sample project</span></div>
            <div className="lab-segment" role="group" aria-label="Compare themes">
              <button aria-pressed={!reference} onClick={() => setReference(false)}>Draft</button>
              <button aria-pressed={reference} onClick={() => setReference(true)}>Current UI</button>
            </div>
          </div>
          <div className="lab-canvas"><Preview /></div>
        </div>
      </div>
    </div>
  );
}

const investigation = new URLSearchParams(location.search).get("prototype") === "investigation";
createRoot(document.getElementById("root")!).render(investigation ? <Investigation /> : <DesignLab />);
