/// <reference types="vite/client" />

import appStyles from "../styles.css?inline";

export const colors = {
  bg: "Canvas",
  panel: "Surface",
  "panel-2": "Raised surface",
  border: "Border",
  text: "Text",
  muted: "Muted text",
  accent: "Accent",
  "accent-text": "Button text",
};

export const fonts = {
  system: ['System UI', 'system-ui, -apple-system, "Segoe UI", sans-serif'],
  segoe: ['Segoe UI', '"Segoe UI", system-ui, sans-serif'],
  humanist: ['Humanist', '"Trebuchet MS", system-ui, sans-serif'],
  serif: ['Georgia', 'Georgia, serif'],
  mono: ['Monospace', 'var(--mono)'],
};

export type Mode = "light" | "dark";
type Color = keyof typeof colors;
type Palette = Partial<Record<Color, string>>;
export type Draft = {
  mode: Mode;
  palette: Record<Mode, Palette>;
  font: keyof typeof fonts;
  radius: number;
  density: "compact" | "current" | "relaxed";
  button: "solid" | "outline" | "soft";
  card: "current" | "flat" | "raised";
};

export const storageKey = "theseus-design-draft-v1";
export const defaults: Draft = {
  mode: matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light",
  palette: { light: {}, dark: {} },
  font: "system",
  radius: 8,
  density: "current",
  button: "solid",
  card: "current",
};

// Read the same token declarations as the app, including its dark overrides.
const sheet = new CSSStyleSheet();
sheet.replaceSync(appStyles);
function tokens(rules: CSSRuleList) {
  const root = Array.from(rules).find(
    (rule): rule is CSSStyleRule => rule instanceof CSSStyleRule && rule.selectorText === ":root",
  );
  const style = root?.style;
  return Object.fromEntries(
    Array.from(style ?? [], (name) => [name, style!.getPropertyValue(name).trim()]),
  );
}
const dark = Array.from(sheet.cssRules).find(
  (rule): rule is CSSMediaRule => rule instanceof CSSMediaRule && rule.conditionText === "(prefers-color-scheme: dark)",
);
const lightTokens = tokens(sheet.cssRules);
export const base = { light: lightTokens, dark: { ...lightTokens, ...(dark && tokens(dark.cssRules)) } };

function restorePalette(value: Palette | undefined): Palette {
  const result: Palette = {};
  for (const key of Object.keys(colors) as Color[]) {
    const color = value?.[key];
    if (typeof color === "string" && /^#[\da-f]{6}$/i.test(color)) result[key] = color;
  }
  return result;
}

export function restoreDraft(): Draft {
  try {
    const saved: Partial<Draft> = JSON.parse(localStorage.getItem(storageKey) ?? "{}");
    return {
      mode: saved.mode === "light" || saved.mode === "dark" ? saved.mode : defaults.mode,
      palette: { light: restorePalette(saved.palette?.light), dark: restorePalette(saved.palette?.dark) },
      font: saved.font && Object.hasOwn(fonts, saved.font) ? saved.font : defaults.font,
      radius: typeof saved.radius === "number" && Number.isInteger(saved.radius)
        && saved.radius >= 0 && saved.radius <= 24 ? saved.radius : defaults.radius,
      density: saved.density === "compact" || saved.density === "relaxed" ? saved.density : defaults.density,
      button: saved.button === "outline" || saved.button === "soft" ? saved.button : defaults.button,
      card: saved.card === "flat" || saved.card === "raised" ? saved.card : defaults.card,
    };
  } catch {
    return defaults;
  }
}

export function themeCSS(draft: Draft, preview = false) {
  const root = preview ? ".lab-preview" : ":root";
  const body = preview ? root : "body";
  const scope = preview ? root + " " : "";
  const vars = { ...base[draft.mode] };
  const palette = draft.palette[draft.mode];
  for (const [name, value] of Object.entries(palette)) vars["--" + name] = value;
  if (palette.accent) {
    vars["--accent-soft"] = "color-mix(in srgb, var(--accent) 18%, var(--panel))";
    vars["--accent-strong"] = "color-mix(in srgb, var(--accent) 85%, var(--text))";
    vars["--focus"] = "0 0 0 3px color-mix(in srgb, var(--accent) 35%, transparent)";
  }
  if (draft.radius !== defaults.radius) {
    vars["--radius"] = draft.radius + "px";
    vars["--radius-sm"] = Math.max(0, draft.radius - 2) + "px";
  }
  const lines = [
    `${root} {\n${Object.entries(vars).map(([key, value]) => `  ${key}: ${value};`).join("\n")}\n}`,
    `${body} { font-family: ${fonts[draft.font][1]}; }`,
  ];
  if (draft.button !== "solid") {
    lines.push(
      `${scope}[data-slot="button"][data-variant="default"] { background: ${draft.button === "soft" ? "var(--accent-soft)" : "var(--panel)"}; color: var(--text); border-color: var(--accent); box-shadow: none; }`,
      `${scope}[data-slot="button"][data-variant="default"]:hover { background: var(--accent); color: var(--accent-text); }`,
    );
  }
  if (draft.card !== "current") {
    lines.push(`${scope}[data-slot="card"] { box-shadow: ${draft.card === "flat" ? "none" : "var(--shadow-2)"}; }`);
  }
  if (draft.density !== "current") {
    const compact = draft.density === "compact";
    lines.push(
      `${scope}[data-slot="card"] { padding: ${compact ? 10 : 22}px; }`,
      `${scope}.thread-item { padding-block: ${compact ? 4 : 10}px; }`,
      `${scope}.timeline { gap: ${compact ? 8 : 18}px; }`,
      `${scope}th, ${scope}td { padding-block: ${compact ? 4 : 10}px; }`,
    );
  }
  return lines.join("\n\n") + "\n";
}
