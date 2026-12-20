from time import perf_counter_ns

from agents.triage_agent import run_triage_agent
from agents.threat_agent import run_threat_agent
from agents.risk_agent import run_risk_agent
from agents.remediation_agent import run_remediation_agent
from agents.report_agent import run_report_agent


def analyze_incident(logs: str, *, stage_timings: dict[str, float] | None = None):
    """Run the pipeline; optionally collect elapsed milliseconds per stage.

    The public response schema is unchanged and timings belong to the caller,
    so concurrent requests never share timing state.
    """
    def timed(name, fn, *args):
        start = perf_counter_ns()
        try:
            return fn(*args)
        finally:
            if stage_timings is not None:
                stage_timings[name] = (perf_counter_ns() - start) / 1_000_000

    triage = timed("triage", run_triage_agent, logs)
    threat = timed("threat", run_threat_agent, logs, triage)
    risk = timed("risk", run_risk_agent, logs, triage, threat)
    remediation = timed("remediation", run_remediation_agent, risk, threat)
    report = timed("report", run_report_agent, triage, threat, risk, remediation)

    return {
        "incident_title":
            report["incident_title"],

        "triage_summary":
            triage["summary"],

        "indicators":
            triage["indicators"],

        "timeline":
            triage["timeline"],

        "mitre_mapping":
            threat["mitre_mapping"],

        "risk":
            risk,

        "remediation_steps":
            remediation,

        "executive_summary":
            report["executive_summary"],

        "technical_report":
            report["technical_report"]
    }
