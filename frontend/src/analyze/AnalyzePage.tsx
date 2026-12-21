import { useState } from "react";
import { AlertTriangle, FileText, Lock, Network } from "lucide-react";
import { api, type Schemas } from "../api/client";

type ArgosResponse = Schemas["ArgosResponse"];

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

export function AnalyzePage() {
  const [logs, setLogs] = useState(samples.bruteForce);
  const [result, setResult] = useState<ArgosResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [reportOpen, setReportOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const analyzeIncident = async () => {
    setLoading(true);
    setResult(null);
    setError(null);
    setReportOpen(false);
    try {
      setResult(await api.analyze({ logs, llm_narrative: false }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
    }
  };

  const downloadReport = () => {
    if (!result) return;
    const content = `ARGOS INCIDENT REPORT

Incident: ${result.incident_title}
Severity: ${result.risk.severity}
Risk Score (rule-derived): ${result.risk.score}/10
Likelihood: ${result.risk.likelihood}
Impact: ${result.risk.impact}
Risk explanation: ${result.risk.explanation}

Executive Summary (${result.narrative_source === "llm" ? "LLM-written" : "template"}):
${result.executive_summary}

Candidate MITRE ATT&CK techniques (unconfirmed):
${result.mitre_mapping.map((item) => `${item.technique_id} - ${item.name} (${item.tactic})`).join("\n")}

Remediation (simulated; requires approval):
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
    <>
      <section className="workspace">
        <div className="panel input-panel">
          <div className="panel-header">
            <div>
              <h2>Security Logs</h2>
              <p>Choose a sample or paste your own logs. Analysis is deterministic; no LLM is called.</p>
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
            {loading ? "Analyzing…" : "Analyze logs"}
          </button>
          {error && <p className="error">Argos could not analyze the logs: {error}</p>}
        </div>

        <div className="panel summary-panel">
          <h2>Incident Overview</h2>
          {!result && <p className="muted">Run an analysis to see detections, hypotheses and proposals.</p>}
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
                <div className="score" title="Rule-derived, not a model confidence">
                  {result.risk.score}/10
                </div>
              </div>
              <p className="hint">{result.risk.explanation}</p>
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
              <p className="summary-text">
                <span className="pill">{result.narrative_source === "llm" ? "LLM-written" : "Template"}</span>{" "}
                {result.executive_summary}
              </p>
            </>
          )}
        </div>
      </section>

      {result && (
        <section className="results">
          <div className="cards">
            <div className="card">
              <Network size={20} />
              <h3>Indicators</h3>
              {result.indicators.map((item) => (
                <p key={`${item.type}:${item.value}`}>
                  <strong>{item.type}:</strong> {item.value}{" "}
                  <span className="muted">{item.description}</span>
                </p>
              ))}
            </div>
            <div className="card">
              <AlertTriangle size={20} />
              <h3>Candidate ATT&CK techniques</h3>
              {result.mitre_mapping.length === 0 && <p className="muted">None.</p>}
              {result.mitre_mapping.map((item) => (
                <p key={item.technique_id} title={item.reason}>
                  <strong>{item.technique_id}</strong> — {item.name}
                </p>
              ))}
            </div>
            <div className="card">
              <Lock size={20} />
              <h3>Proposed response</h3>
              {result.remediation_steps.map((step) => (
                <p key={step}>• {step}</p>
              ))}
            </div>
          </div>

          <div className="panel timeline-panel">
            <h2>Timeline</h2>
            <div className="timeline-compact">
              {result.timeline.map((event, index) => (
                <div className="timeline-row" key={index}>
                  <span>{event.timestamp}</span>
                  <p>
                    {event.event}
                    <br />
                    <small className="muted">{event.significance}</small>
                  </p>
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
    </>
  );
}
