import { useState } from "react";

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
2026-06-28 03:18:33 IDS_ALERT type=possible_c2_beacon severity=high host=workstation-22`,
};

export function AnalyzePage() {
  const [logs, setLogs] = useState(samples.bruteForce);
  const [result, setResult] = useState<ArgosResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [narrative, optIn] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const analyzeIncident = async () => {
    if (narrative && !window.confirm("Request a potentially billable OpenAI summary from the server?"))
      return;
    setLoading(true);
    setResult(null);
    setError(null);

    try {
      setResult(await api.analyze({ logs, llm_narrative: narrative }));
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
    <section className="page split analysis">
      <div>
        <h1>Log analysis</h1>
        <p>
          Paste log lines to run the same detectors and hypotheses. Results are separate from the simulation.
        </p>
        <div className="row">
          <select
            aria-label="Log sample"
            disabled={loading}
            defaultValue="bruteForce"
            onChange={(e) => {
              setLogs(samples[e.target.value as keyof typeof samples]);
              setResult(null);
              setError(null);
            }}
          >
            <option value="bruteForce">Brute force compromise</option>
            <option value="insiderThreat">Insider threat</option>
            <option value="malwareBeacon">Malware beacon</option>
          </select>
          <code>
            {logs ? logs.split("\n").length : 0} lines · {logs.length}/20000
          </code>
        </div>
        <textarea
          aria-label="Security logs"
          value={logs}
          maxLength={20000}
          disabled={loading}
          spellCheck={false}
          onChange={(e) => {
            setLogs(e.target.value);
            setResult(null);
          }}
        />
        <label>
          <input
            type="checkbox"
            checked={narrative}
            disabled={loading}
            onChange={(e) => optIn(e.target.checked)}
          />{" "}
          LLM-written summary · {narrative ? "on" : "off"}
        </label>
        <p>
          Optional, potentially billable. Requires a server key and sends structured findings to OpenAI. Only
          the summary changes.
        </p>
        <div className="tools">
          <button className="primary" disabled={loading || !logs.trim()} onClick={analyzeIncident}>
            {loading ? "Analyzing…" : "Analyze"}
          </button>
          <button className="btn" disabled={!result} onClick={downloadReport}>
            Export report
          </button>
        </div>
        <p>Batch mode has no history or learning period. Rules see only these lines.</p>
        {error && (
          <p role="alert" className="bad">
            {error}
          </p>
        )}
      </div>
      <div aria-live="polite">
        {result ? (
          <>
            <small>
              {result.narrative_source === "llm"
                ? "LLM-written summary · unvalidated"
                : "Template summary · no LLM used"}
            </small>
            <h2 className="editorial">{result.incident_title}</h2>
            <p>{result.triage_summary}</p>
            <h2>
              {result.risk.score.toFixed(1)} / 10 · {result.risk.severity}
            </h2>
            <p>{result.risk.explanation}</p>
            <p>{result.executive_summary}</p>
            <small>Indicators</small>
            {result.indicators.map((x, i) => (
              <div className="line" key={i}>
                {x.type} <code>{x.value}</code> {x.description}
              </div>
            ))}
            <small>Candidate techniques · unconfirmed</small>
            {result.mitre_mapping.map((x) => (
              <details key={x.technique_id}>
                <summary>
                  {x.technique_id} · {x.name}
                </summary>
                {x.reason}
              </details>
            ))}
            <small>Evidence timeline</small>
            {result.timeline.map((x, i) => (
              <details key={i}>
                <summary>
                  <time>{x.timestamp}</time> {x.event}
                </summary>
                {x.significance}
              </details>
            ))}
            <small>Proposed responses · simulation only</small>
            {result.remediation_steps.map((x) => (
              <div className="line" key={x}>
                {x}
              </div>
            ))}
            <details>
              <summary>Technical report</summary>
              <pre>{result.technical_report}</pre>
            </details>
          </>
        ) : (
          <h2>Results will appear here</h2>
        )}
      </div>
    </section>
  );
}
