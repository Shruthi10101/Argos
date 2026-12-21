import re


def run_triage_agent(logs: str):

    ip_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    user_pattern = r"user=([a-zA-Z0-9_.-]+)"

    ips = sorted(set(re.findall(ip_pattern, logs)))
    users = sorted(set(re.findall(user_pattern, logs)))

    indicators = []

    for ip in ips:
        indicators.append({
            "type": "IP Address",
            "value": ip,
            "description": "Observed in security logs"
        })

    for user in users:
        indicators.append({
            "type": "User Account",
            "value": user,
            "description": "Account involved in suspicious activity"
        })

    timeline = []

    for line in logs.splitlines():

        timestamp_match = re.search(
            r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}",
            line
        )

        if timestamp_match:

            timestamp = timestamp_match.group(0)

            timeline.append({
                "timestamp": timestamp,
                "event": line.replace(timestamp, "").strip(),
                "significance": "Security event requiring investigation"
            })

    return {
        "summary":
            f"Identified {len(timeline)} events, "
            f"{len(ips)} IP addresses, "
            f"and {len(users)} user accounts.",

        "indicators": indicators,
        "timeline": timeline,
        "ips": ips,
        "users": users
    }
