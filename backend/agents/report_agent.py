def run_report_agent(
    triage,
    threat,
    risk,
    remediation
):

    title = (
        "Potential Credential Compromise "
        "with Suspicious Post-Login Activity"
    )

    executive_summary = (
        f"Argos identified a "
        f"{risk['severity'].lower()} severity incident "
        "involving suspicious authentication activity "
        "and possible unauthorized access."
    )

    technical_report = f"""
Incident Summary:
{triage['summary']}

Threat Findings:
{threat['summary']}

Risk Level:
{risk['severity']} ({risk['score']}/10)

Recommended Actions:
"""

    for step in remediation:
        technical_report += f"\n- {step}"

    return {
        "incident_title": title,
        "executive_summary": executive_summary,
        "technical_report": technical_report
    }