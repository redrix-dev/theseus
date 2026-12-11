import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { fileURLToPath } from "node:url";
import { mockApi } from "./mock-api";

// `npm run dev` proxies the API to a running THESEUS server (default port 8790).
export default defineConfig(({ command, mode }) => {
  const mock = command === "serve" && (mode === "mock" || mode === "mock-empty");
  return {
    plugins: [react(), tailwindcss(), mock && mockApi(mode === "mock-empty")],
    resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
    server: mock || mode === "design"
      ? { host: "127.0.0.1", port: mock ? 5175 : 5174, strictPort: true }
      : { proxy: { "/api": "http://127.0.0.1:8790" } },
    build: { outDir: "dist", emptyOutDir: true },
  };
});
