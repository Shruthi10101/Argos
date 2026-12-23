"""Heuristic MITRE ATT&CK candidate mapping with event-level correlation.

These are investigation leads, not proof of compromise. Correlation uses
the supplied log order; callers should provide chronologically ordered logs.
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class LogEvent:
    line: int
    kind: str
    fields: dict[str, str]


def parse_events(logs: str) -> list[LogEvent]:
    events = []
    for line_no, line in enumerate(logs.splitlines(), 1):
        line = re.sub(r"^\s*\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\s+", "", line)
        parts = line.strip().split(maxsplit=1)
        if not parts:
            continue
        fields = dict(re.findall(r"(?:^|\s)([\w.-]+)=([^\s]+)", parts[1].lower())) if len(parts) > 1 else {}
        events.append(LogEvent(line_no, parts[0].lower(), fields))
    return events


def matching_lines(technique_id: str, events: list[LogEvent]) -> list[int] | None:
    """Return supporting line numbers for correlated rules; None for legacy rules."""
    if technique_id == "T1078":
        failures = {}
        matches = set()
        for event in events:
            identity = (event.fields.get("user"), event.fields.get("ip"))
            if not all(identity):
                continue
            if event.kind == "failed_login":
                failures[identity] = event.line
            elif event.kind == "login_success" and identity in failures:
                matches.update((failures[identity], event.line))
        return sorted(matches)
    if technique_id == "T1041":
        return [e.line for e in events if e.kind == "outbound_connection" and e.fields.get("port") == "4444"]
    if technique_id == "T1052":
        return [e.line for e in events if e.kind == "data_transfer" and e.fields.get("destination") in {"usb", "external_drive"}]
    if technique_id == "T1071":
        return [e.line for e in events if e.kind == "ids_alert" and e.fields.get("type") in {"possible_c2", "possible_c2_beacon", "beacon"}]
    return None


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
    events = parse_events(logs)

    for attack in MITRE_KNOWLEDGE.values():
        matched_any = any(k.lower() in logs_lower for k in attack["keywords"])
        matched_all = all(r.lower() in logs_lower for r in attack.get("requires", []))

        evidence = matching_lines(attack["technique_id"], events)
        if evidence is not None:
            matched = bool(evidence)
            reason = f"Candidate {attack['name']}; supporting log lines: {', '.join(map(str, evidence))}. Not proof of compromise."
        else:
            matched = matched_any and matched_all
            reason = f"Matched indicators related to {attack['name']}; investigate in context."

        if matched:
            results.append({
                "technique_id": attack["technique_id"],
                "name": attack["name"],
                "tactic": attack["tactic"],
                "reason": reason,
            })

    return results

