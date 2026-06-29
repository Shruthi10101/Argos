MITRE_KNOWLEDGE = {
    "brute_force": {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "keywords": [
            "failed_login",
            "brute_force",
            "ssh"
        ]
    },

    "valid_accounts": {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Defense Evasion",
        "keywords": [
            "login_success",
            "admin"
        ]
    },

    "exfiltration": {
        "technique_id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "keywords": [
            "outbound_connection",
            "port=4444"
        ]
    }
}


def map_to_mitre(logs: str):

    logs_lower = logs.lower()

    results = []

    for attack in MITRE_KNOWLEDGE.values():

        if any(
            keyword.lower() in logs_lower
            for keyword in attack["keywords"]
        ):

            results.append({
                "technique_id": attack["technique_id"],
                "name": attack["name"],
                "tactic": attack["tactic"],
                "reason": f"Matched indicators related to {attack['name']}."
            })

    return results