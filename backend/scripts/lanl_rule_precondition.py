"""How many window red-team events meet the login rule's precondition (counts only).

    uv run python scripts/lanl_rule_precondition.py SUBSET_DIR

The rule (``FailedThenSuccessfulLogin``) needs at least 3 failed logons with the same
destination account, source and destination computer within 15 minutes before a successful
logon. This reads only the subset's telemetry and red-team labels, never detector output.
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

folder = Path(sys.argv[1])
redteam = set()
for line in (folder / "redteam.txt").read_text().splitlines():
    when, account, source, target = line.split(",")
    redteam.add((int(when), account, source, target))
failures: dict[tuple[str, str, str], list[int]] = defaultdict(list)
logons: dict[tuple[int, str, str, str], str] = {}
with (folder / "auth.txt").open() as handle:
    for line in handle:
        p = line.rstrip("\n").split(",")
        if p[7] != "LogOn":
            continue
        t, key = int(p[0]), (p[2], p[3], p[4])
        if p[8] == "Fail":
            failures[key].append(t)
        if (t, p[1], p[3], p[4]) in redteam:
            logons[(t, p[1], p[3], p[4])] = p[8]
counts = {"redteam_logons_found": len(logons), "successful": 0, "preceded_by_3_failures": 0}
for (t, user, src, dst), result in logons.items():
    if result != "Success":
        continue
    counts["successful"] += 1
    prior = [f for f in failures.get((user, src, dst), []) if t - 900 <= f <= t]
    counts["preceded_by_3_failures"] += len(prior) >= 3
counts["failed_logons_in_window"] = sum(len(v) for v in failures.values())
print(json.dumps(counts, indent=2))
