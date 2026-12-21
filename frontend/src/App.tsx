import { useState } from "react";
import { Shield } from "lucide-react";
import { AnalyzePage } from "./analyze/AnalyzePage";
import { Dashboard } from "./investigation/Dashboard";
import "./App.css";

type Tab = "investigate" | "analyze";

function App() {
  const [tab, setTab] = useState<Tab>("investigate");

  return (
    <main className="page">
      <header className="topbar">
        <div className="brand">
          <Shield size={22} />
          <div>
            <strong>Argos</strong>
            <span>Evidence-driven security investigation · all response actions are simulated</span>
          </div>
        </div>
        <nav className="tabs">
          <button className={tab === "investigate" ? "active" : ""} onClick={() => setTab("investigate")}>
            Investigations
          </button>
          <button className={tab === "analyze" ? "active" : ""} onClick={() => setTab("analyze")}>
            Analyze pasted logs
          </button>
        </nav>
      </header>

      {tab === "investigate" ? <Dashboard /> : <AnalyzePage />}

      <footer className="footer">
        Phase 1 vertical slice · FastAPI · React · React Flow · in-memory adapters · deterministic, no LLM by
        default
      </footer>
    </main>
  );
}

export default App;
