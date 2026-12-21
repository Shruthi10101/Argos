from knowledge.mitre import map_to_mitre
from llm_client import call_llm


def run_threat_agent(logs: str, triage_result: dict):

    mitre_matches = map_to_mitre(logs)

    system_prompt = """
You are a senior cybersecurity threat analyst.

Analyze security logs and determine:
- likely attack techniques
- attacker behavior
- suspicious activity
- possible compromise indicators

Keep the response technical and concise.
"""

    user_prompt = f"""
Security logs:

{logs}

Indicators:
{triage_result['indicators']}

Timeline:
{triage_result['timeline']}
"""

    analysis = call_llm(
        system_prompt,
        user_prompt
    )

    return {
        "summary": analysis,
        "mitre_mapping": mitre_matches
    }
