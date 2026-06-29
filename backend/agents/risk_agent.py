def run_risk_agent(logs: str, triage_result: dict, threat_result: dict):

    score = 3.0

    logs_lower = logs.lower()

    if "ids_alert" in logs_lower:
        score += 1.5

    if "severity=high" in logs_lower:
        score += 1.5

    if (
        "failed_login" in logs_lower
        and "login_success" in logs_lower
    ):
        score += 1.5

    if "/etc/passwd" in logs_lower:
        score += 1.0

    if "outbound_connection" in logs_lower:
        score += 1.5

    score = min(score, 10.0)

    if score >= 8:
        severity = "Critical"
        likelihood = "High"
        impact = "High"

    elif score >= 6:
        severity = "High"
        likelihood = "Medium"
        impact = "High"

    elif score >= 4:
        severity = "Medium"
        likelihood = "Medium"
        impact = "Medium"

    else:
        severity = "Low"
        likelihood = "Low"
        impact = "Low"

    return {
        "likelihood": likelihood,
        "impact": impact,
        "severity": severity,
        "score": score,
        "explanation":
            "Risk score is based on authentication anomalies, "
            "suspicious file access, IDS alerts, and outbound activity."
    }
    