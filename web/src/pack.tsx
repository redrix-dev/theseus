import { createContext, useContext } from "react";
import { Pack } from "./api";

// The project's vocabulary, available to any view. Labels for sources and
// outcomes come from here, so a pack that renames one needs no component
// change. One provider, no prop drilling.
const PackContext = createContext<Pack | undefined>(undefined);

export const PackProvider = PackContext.Provider;

export function usePack(): Pack | undefined {
  return useContext(PackContext);
}
