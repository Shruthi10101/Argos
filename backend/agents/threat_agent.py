from knowledge.mitre import map_to_mitre


def run_threat_agent(logs: str, triage_result: dict):

    mitre_matches = map_to_mitre(logs)

    suspicious_patterns = []

    logs_lower = logs.lower()

    if (
        "failed_login" in logs_lower
        and "login_success" in logs_lower
    ):
        suspicious_patterns.append(
            "Repeated failed logins followed by a successful login may indicate credential compromise."
        )

    if (
        "/etc/passwd" in logs_lower
    ):
        suspicious_patterns.append(
            "Sensitive system file access may indicate post-compromise reconnaissance."
        )

    if (
        "outbound_connection" in logs_lower
    ):
        suspicious_patterns.append(
            "Outbound communication may indicate exfiltration or command-and-control traffic."
        )

    return {
        "summary":
            "Suspicious authentication and post-authentication behavior detected.",

        "patterns": suspicious_patterns,

        "mitre_mapping": mitre_matches
    }