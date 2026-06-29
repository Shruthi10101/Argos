from llm_client import call_llm


def clean_report_text(text: str) -> str:
    return (
        text
        .replace("**Executive Summary**", "Executive Summary:")
        .replace("**Technical Summary**", "Technical Summary:")
        .replace("**Events Identified:**", "Events Identified:")
        .replace("**Indicators:**", "Indicators:")
        .replace("**Recommended Actions:**", "Recommended Actions:")
        .replace("**Risk Assessment:**", "Risk Assessment:")
        .replace("**", "")
    )


def run_report_agent(
    triage,
    threat,
    risk,
    remediation
):

    system_prompt = """
You are a security incident report writer.

Produce:
- one executive summary paragraph
- one technical summary paragraph

Rules:
- Do not use markdown.
- Do not use bold formatting.
- Do not use asterisks.
- Keep the report concise.
- Write in a professional security-operations tone.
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

    clean_report = clean_report_text(report)

    return {
        "incident_title": "AI Security Incident Analysis",
        "executive_summary": clean_report,
        "technical_report": clean_report
    }

