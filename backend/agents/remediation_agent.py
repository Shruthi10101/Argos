from llm_client import call_llm


def run_remediation_agent(
    risk_result,
    threat_result
):

    system_prompt = """
You are a cybersecurity incident response expert.

Provide:
- containment steps
- eradication steps
- recovery actions
- prevention recommendations

Use bullet points.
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

    return response.split("\n")