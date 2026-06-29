from llm_client import call_llm


def run_report_agent(
    triage,
    threat,
    risk,
    remediation
):

    system_prompt = """
You are a security incident report writer.

Produce:
- executive summary
- technical summary

Be concise and professional.
"""

    user_prompt = f"""
Triage:
{triage}

Threat:
{threat}

Risk:
{risk}

Remediation:
{remediation}
"""

    report = call_llm(
        system_prompt,
        user_prompt
    )

    return {
        "incident_title":
            "AI Security Incident Analysis",

        "executive_summary":
            report,

        "technical_report":
            report
    }