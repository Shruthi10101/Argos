import { useState } from "react";
import { Shield, AlertTriangle, FileText, Activity, Lock, Network } from "lucide-react";
import "./App.css";

type Indicator = { type: string; value: string; description: string };
type TimelineEvent = { timestamp: string; event: string; significance: string };
type MitreTechnique = { technique_id: string; name: string; tactic: string; reason: string };

type ArgosResponse = {
  incident_title: string;
  triage_summary: string;
  indicators: Indicator[];
  timeline: TimelineEvent[];
  mitre_mapping: MitreTechnique[];
  risk: {
  likelihood: string;
  impact: string;
  severity: string;
  score: number;
  confidence: number;
  explanation: string;
};
  remediation_steps: string[];
  executive_summary: string;
  technical_report: string;
};

// Set VITE_API_URL at build time for deployment (e.g. https://argos-api.onrender.com).
const API_URL = (import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000").replace(/\/$/, "");

const samples = {
  bruteForce: `2026-06-28 02:14:22 FAILED_LOGIN user=admin ip=185.220.101.45 count=12
2026-06-28 02:16:10 FIREWALL_BLOCK src=185.220.101.45 dst=10.0.0.12 port=22 protocol=SSH
2026-06-28 02:18:33 IDS_ALERT type=brute_force severity=high src=185.220.101.45
2026-06-28 02:21:09 LOGIN_SUCCESS user=admin ip=185.220.101.45
2026-06-28 02:22:41 FILE_ACCESS user=admin file=/etc/passwd action=read
2026-06-28 02:25:30 OUTBOUND_CONNECTION src=10.0.0.12 dst=91.234.33.20 port=4444 protocol=TCP`,

  insiderThreat: `2026-06-28 18:04:11 LOGIN_SUCCESS user=jdoe ip=10.0.0.34
2026-06-28 18:09:02 FILE_ACCESS user=jdoe file=/finance/payroll_2026.xlsx action=read
2026-06-28 18:11:45 FILE_ACCESS user=jdoe file=/finance/payroll_2026.xlsx action=download
2026-06-28 18:15:09 USB_DEVICE user=jdoe device=external_drive action=mounted
2026-06-28 18:18:44 DATA_TRANSFER user=jdoe destination=usb size=742MB
2026-06-28 18:22:01 LOGOUT user=jdoe ip=10.0.0.34`,

  malwareBeacon: `2026-06-28 03:02:14 PROCESS_START host=workstation-22 process=unknown.exe user=mlee
2026-06-28 03:03:18 DNS_QUERY host=workstation-22 domain=update-checker-security.net
2026-06-28 03:04:21 OUTBOUND_CONNECTION src=10.0.0.44 dst=45.83.12.91 port=443 protocol=HTTPS
2026-06-28 03:09:21 OUTBOUND_CONNECTION src=10.0.0.44 dst=45.83.12.91 port=443 protocol=HTTPS
2026-06-28 03:14:21 OUTBOUND_CONNECTION src=10.0.0.44 dst=45.83.12.91 port=443 protocol=HTTPS
2026-06-28 03:18:33 IDS_ALERT type=possible_c2_beacon severity=high host=workstation-22`
};

function App() {
  const [logs, setLogs] = useState(samples.bruteForce);
  const [result, setResult] = useState<ArgosResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [reportOpen, setReportOpen] = useState(false);

  const getTags = () => {
    if (!result) return [];
    const text = `${logs} ${result.technical_report}`.toLowerCase();
    const tags = [];

    if (text.includes("brute")) tags.push("Brute Force");
    if (text.includes("credential") || text.includes("login_success")) tags.push("Credential Risk");
    if (text.includes("usb") || text.includes("payroll")) tags.push("Insider Threat");
    if (text.includes("outbound") || text.includes("beacon") || text.includes("c2")) tags.push("C2 Activity");
    if (text.includes("exfiltration") || text.includes("data_transfer")) tags.push("Data Exfiltration");

    return tags.length ? tags : ["Security Event"];
  };

  const analyzeIncident = async () => {
    setLoading(true);
    setResult(null);
    setReportOpen(false);

    try {
      const response = await fetch(`${API_URL}/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ logs }),
      });

      if (!response.ok) {
        const body = await response.json().catch(() => null);
        const detail = typeof body?.detail === "string" ? body.detail : `Backend error: ${response.status}`;
        throw new Error(detail);
      }

      const data = await response.json();
      setResult(data);
    } catch (error) {
      console.error(error);
      const message = error instanceof Error ? error.message : "Unknown error";
      alert(`Argos could not analyze the incident: ${message}`);
    } finally {
      setLoading(false);
    }
  };

  const downloadReport = () => {
    if (!result) return;

    const content = `ARGOS INCIDENT REPORT

Incident: ${result.incident_title}
Severity: ${result.risk.severity}
Risk Score: ${result.risk.score}/10
Likelihood: ${result.risk.likelihood}
Impact: ${result.risk.impact}

Executive Summary:
${result.executive_summary}

MITRE ATT&CK Mapping:
${result.mitre_mapping.map((item) => `${item.technique_id} - ${item.name} (${item.tactic})`).join("\n")}

Remediation:
${result.remediation_steps.map((step) => `- ${step}`).join("\n")}

Technical Report:
${result.technical_report}
`;

    const blob = new Blob([content], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");

    a.href = url;
    a.download = "argos_incident_report.txt";
    a.click();

    URL.revokeObjectURL(url);
  };

  return (
    <main className="page">
      <section className="hero">
        <div>
          <div className="eyebrow">
            <Shield size={16} />
            Multi-agent incident response
          </div>
          <h1>Argos</h1>
          <p>
            AI-powered security analysis that converts raw logs into threat intelligence,
            MITRE mappings, risk scoring, and executive incident reports.
          </p>
        </div>

        <div className="hero-card">
          <p>Agent Pipeline</p>
          <strong>Triage → Threat → Risk → Remediation → Report</strong>
        </div>
      </section>

      <section className="workspace">
        <div className="panel input-panel">
          <div className="panel-header">
            <div>
              <h2>Security Logs</h2>
              <p>Choose a scenario or paste your own logs.</p>
            </div>

            <select
              className="sample-select"
              onChange={(e) => setLogs(samples[e.target.value as keyof typeof samples])}
              defaultValue="bruteForce"
            >
              <option value="bruteForce">Brute Force Compromise</option>
              <option value="insiderThreat">Insider Threat</option>
              <option value="malwareBeacon">Malware Beaconing</option>
            </select>
          </div>

          <textarea value={logs} onChange={(e) => setLogs(e.target.value)} />

          <button className="primary-button" onClick={analyzeIncident} disabled={loading}>
            {loading ? "Analyzing incident..." : "Analyze Incident"}
          </button>
        </div>

        <div className="panel summary-panel">
          <h2>Incident Overview</h2>

          {!result && <p className="muted">Run an analysis to generate incident intelligence.</p>}

          {result && (
            <>
              <button className="export-button" onClick={downloadReport}>
                Export Incident Report
              </button>

              <div className="severity-card">
                <div>
                  <span>Severity</span>
                  <h3>{result.risk.severity}</h3>
                </div>
                <div className="score">{result.risk.score}/10</div>
              </div>

              <div className="tag-row">
                {getTags().map((tag) => (
                  <span className="tag" key={tag}>{tag}</span>
                ))}
              </div>

              <div className="confidence-card">
  {/* Derived from the rule-based risk score (min(95, score*10+5)); not a model confidence. */}
  <span title="Derived from the rule-based risk score; not an AI model confidence">Heuristic confidence</span>
  <strong>{result.risk.confidence}%</strong>
</div>

              <div className="mini-grid">
                <div>
                  <span>Likelihood</span>
                  <strong>{result.risk.likelihood}</strong>
                </div>
                <div>
                  <span>Impact</span>
                  <strong>{result.risk.impact}</strong>
                </div>
              </div>

              <p className="summary-text">{result.executive_summary}</p>
            </>
          )}
        </div>
      </section>

      {result && (
        <section className="results">
          <div className="section-title">
            <Activity size={18} />
            <h2>Agent Analysis</h2>
          </div>

          <div className="agent-strip">
            {["Triage", "Threat", "Risk", "Remediation", "Report"].map((agent) => (
              <div className="agent-badge" key={agent}>✓ {agent} Agent</div>
            ))}
          </div>

          <div className="cards">
            <div className="card">
              <Network size={20} />
              <h3>Indicators</h3>
              {result.indicators.map((item, index) => (
                <p key={index}><strong>{item.type}:</strong> {item.value}</p>
              ))}
            </div>

            <div className="card">
              <AlertTriangle size={20} />
              <h3>MITRE ATT&CK Mapping</h3>
              {result.mitre_mapping.map((item) => (
                <p key={item.technique_id}>
                  <strong>{item.technique_id}</strong> — {item.name}
                </p>
              ))}
            </div>

            <div className="card">
              <Lock size={20} />
              <h3>Remediation</h3>
              {result.remediation_steps.slice(0, 6).map((step, index) => (
                <p key={index}>• {step.replace(/^\d+\.\s*/, "")}</p>
              ))}
            </div>
          </div>

          <div className="panel timeline-panel">
            <h2>Incident Timeline</h2>
            <div className="timeline-compact">
              {result.timeline.map((event, index) => (
                <div className="timeline-row" key={index}>
                  <span>{event.timestamp}</span>
                  <p>{event.event}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="panel report-panel">
            <button className="report-toggle" onClick={() => setReportOpen(!reportOpen)}>
              <FileText size={18} />
              {reportOpen ? "Hide Technical Report" : "Show Technical Report"}
            </button>

            {reportOpen && <pre>{result.technical_report}</pre>}
          </div>
        </section>
      )}

    <footer className="footer">
  FastAPI • React • TypeScript • OpenAI API • MITRE ATT&CK
</footer>
    </main>
  );
}

export default App;