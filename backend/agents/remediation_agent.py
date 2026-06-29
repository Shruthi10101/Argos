def run_remediation_agent(risk_result: dict):

    steps = []

    if risk_result["severity"] in ["High", "Critical"]:
        steps.append(
            "Escalate the incident to the security operations team."
        )

    steps.extend([
        "Disable or reset compromised user accounts.",
        "Block suspicious IP addresses at the firewall.",
        "Review authentication logs for additional compromise indicators.",
        "Rotate privileged credentials.",
        "Inspect affected systems for persistence mechanisms.",
        "Investigate outbound connections for possible exfiltration.",
        "Preserve logs for forensic analysis."
    ])

    return steps