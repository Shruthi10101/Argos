from llm_client import call_llm


def run_remediation_agent(
    risk_result,
    threat_result
):

    system_prompt = """
You are a cybersecurity incident response expert.

Provide exactly 6 concise remediation actions:
- 2 containment actions
- 2 eradication actions
- 2 recovery/prevention actions

Rules:
- Each action must be under 15 words.
- No markdown headings.
- No long explanations.
- Start each action with a strong verb.
"""

    user_prompt = f"""
Risk:

{risk_result}

Threat findings:

{threat_result}
"""

    response = call_llm(
        system_prompt,
        user_prompt
    )

    return [
        line.strip("-• ").strip()
        for line in response.split("\n")
        if line.strip()
    ]