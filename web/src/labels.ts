import { Pack } from "./api";

// Vocabulary labels come from the project's pack, not from this file. The id is
// what the database stores; the label is what a person reads. A pack that
// renames an outcome or a source needs no UI change.

export function sourceLabel(pack: Pack | undefined, id: string): string {
  return pack?.sources.find((s) => s.id === id)?.label || id;
}

export function outcomeLabel(pack: Pack | undefined, id: string): string {
  return pack?.outcomes.find((o) => o.id === id)?.label || id.replaceAll("_", " ");
}

export function artifactLabel(pack: Pack | undefined, id: string): string {
  return pack?.artifacts.find((a) => a.id === id)?.label || id;
}
