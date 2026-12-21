def run_risk_agent(logs: str, triage_result: dict, threat_result: dict):

    score = 2.0
    logs_lower = logs.lower()

    if "failed_login" in logs_lower:
        score += 1.0

    if "ids_alert" in logs_lower:
        score += 1.5

    if "severity=high" in logs_lower:
        score += 1.5

    if "failed_login" in logs_lower and "login_success" in logs_lower:
        score += 2.0

    if "payroll" in logs_lower or "finance" in logs_lower:
        score += 2.0

    if "download" in logs_lower:
        score += 1.5

    if "usb_device" in logs_lower or "external_drive" in logs_lower:
        score += 1.5

    if "data_transfer" in logs_lower:
        score += 2.0

    if "/etc/passwd" in logs_lower:
        score += 1.0

    if "outbound_connection" in logs_lower:
        score += 1.5

    if "port=4444" in logs_lower:
        score += 1.5

    if "possible_c2" in logs_lower or "beacon" in logs_lower:
        score += 2.0

    score = min(score, 10.0)
    confidence = min(95, int(score * 10 + 5))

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

    explanation = (
        "Risk score is based on authentication anomalies, sensitive data access, "
        "data transfer behavior, endpoint activity, IDS alerts, and outbound network indicators."
    )

    return {
        "likelihood": likelihood,
        "impact": impact,
        "severity": severity,
        "score": round(score, 1),
        "confidence": confidence,
        "explanation": explanation,
    }
