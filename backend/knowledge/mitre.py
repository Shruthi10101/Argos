"""Rule-based MITRE ATT&CK mapping.

A technique matches when ANY of its `keywords` appears in the logs
and ALL of its `requires` (if given) appear too. `requires` keeps
broad signals like a normal login from triggering on their own.
"""

MITRE_KNOWLEDGE = {
    "brute_force": {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "keywords": ["failed_login", "brute_force"],
    },
    "valid_accounts": {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        # A successful login only matters here after failed attempts.
        "keywords": ["login_success"],
        "requires": ["failed_login"],
    },
    "credential_dumping": {
        "technique_id": "T1003.008",
        "name": "OS Credential Dumping: /etc/passwd and /etc/shadow",
        "tactic": "Credential Access",
        "keywords": ["/etc/passwd", "/etc/shadow"],
    },
    "local_data_collection": {
        "technique_id": "T1005",
        "name": "Data from Local System",
        "tactic": "Collection",
        "keywords": ["action=download"],
    },
    "physical_exfiltration": {
        "technique_id": "T1052",
        "name": "Exfiltration Over Physical Medium",
        "tactic": "Exfiltration",
        "keywords": ["usb_device", "external_drive", "destination=usb"],
    },
    "c2_application_protocol": {
        "technique_id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "keywords": ["possible_c2", "beacon"],
    },
    "exfiltration_c2": {
        "technique_id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "keywords": ["port=4444"],
        "requires": ["outbound_connection"],
    },
}


def map_to_mitre(logs: str):
    logs_lower = logs.lower()
    results = []

    for attack in MITRE_KNOWLEDGE.values():
        matched_any = any(k.lower() in logs_lower for k in attack["keywords"])
        matched_all = all(r.lower() in logs_lower for r in attack.get("requires", []))

        if matched_any and matched_all:
            results.append({
                "technique_id": attack["technique_id"],
                "name": attack["name"],
                "tactic": attack["tactic"],
                "reason": f"Matched indicators related to {attack['name']}.",
            })

    return results
