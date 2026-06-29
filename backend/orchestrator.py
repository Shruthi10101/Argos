from agents.triage_agent import run_triage_agent
from agents.threat_agent import run_threat_agent
from agents.risk_agent import run_risk_agent
from agents.remediation_agent import run_remediation_agent
from agents.report_agent import run_report_agent


def analyze_incident(logs: str):

    triage = run_triage_agent(logs)

    threat = run_threat_agent(
        logs,
        triage
    )

    risk = run_risk_agent(
        logs,
        triage,
        threat
    )

    remediation = run_remediation_agent(
    risk,
    threat
)

    report = run_report_agent(
        triage,
        threat,
        risk,
        remediation
    )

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