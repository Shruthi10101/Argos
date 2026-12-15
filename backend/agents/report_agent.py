import re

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


def split_report(text: str) -> tuple[str, str]:
    """Split the LLM output into (executive, technical) paragraphs.

    Falls back to using the whole text for both when the model
    doesn't label the sections.
    """
    match = re.search(r"technical summary\s*:?", text, flags=re.IGNORECASE)
    if not match:
        cleaned = text.strip()
        return cleaned, cleaned

    executive = text[:match.start()]
    executive = re.sub(
        r"^\s*executive summary\s*:?", "", executive, flags=re.IGNORECASE
    ).strip()
    technical = text[match.end():].strip()

    if not executive or not technical:
        cleaned = text.strip()
        return cleaned, cleaned
    return executive, technical


def run_report_agent(
    triage,
    threat,
    risk,
    remediation
):

    system_prompt = """
You are a security incident report writer.

Produce exactly two sections, each starting with its label on its own line:
Executive Summary:
<one paragraph for leadership>
Technical Summary:
<one paragraph for the security team>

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

    executive, technical = split_report(clean_report_text(report))

    return {
        "incident_title": "AI Security Incident Analysis",
        "executive_summary": executive,
        "technical_report": technical
    }

