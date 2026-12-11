import { Button } from "@/components/ui/button";
import { Component, ReactNode, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "@fontsource-variable/geist";
import "./theme.css";
import "./styles.css";

// Without this, any render error leaves a blank page with nothing to report.
class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    const e = this.state.error;
    if (!e) return this.props.children;
    return (
      <div className="pad">
        <h2>The UI crashed</h2>
        <p className="muted">Reload to try again. If it keeps happening, this is the error to report:</p>
        <pre className="mono rounded-xl border border-border bg-card p-4">{`${e.name}: ${e.message}\n\n${e.stack ?? ""}`}</pre>
        <Button variant="outline" onClick={() => location.reload()}>
          Reload
        </Button>
      </div>
    );
  }
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>,
);
