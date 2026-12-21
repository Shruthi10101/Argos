import re

from llm_client import call_llm

MAX_ACTIONS = 6


def parse_actions(text: str) -> list[str]:
    """Turn the LLM's list into clean action strings.

    Strips bullets and numbering and drops section headings
    such as "Containment:".
    """
    actions = []
    for line in text.splitlines():
        line = re.sub(r"^\s*(?:[-•*]|\d+[.)])\s*", "", line).strip()
        if not line or line.endswith(":"):
            continue
        actions.append(line)
    return actions[:MAX_ACTIONS]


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

    return parse_actions(response)
