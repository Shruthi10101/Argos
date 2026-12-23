"""Red-team label qualification over the whole archive (counts only).

    uv run python scripts/lanl_qualify_labels.py EXTRACT REDTEAM OUT

Input: every auth.txt line whose time equals a red-team time (extracted in one archive pass),
and redteam.txt. The association counts use the evaluation's own code (read_auth + associate);
the diagnostics count alternative joins by hand and are not used for scoring.
"""

import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from argos_evaluation.public import associate, parse_redteam
from argos_ingestion import lanl

extract, redteam_path, out = (Path(p) for p in sys.argv[1:4])
lines = extract.read_text().splitlines()
records = parse_redteam(redteam_path.read_text().splitlines())
skipped: list[lanl.Skipped] = []
events = list(
    lanl.read_auth(
        lines,
        origin=datetime(2026, 1, 1, tzinfo=UTC),
        file_name="auth-at-redteam-times.txt",
        max_records=len(lines) + 1,
        skipped=skipped,
    )
)
association = associate(events, records)

by_key: dict[tuple, list[list[str]]] = {}
for line in lines:
    p = line.split(",")
    by_key.setdefault((int(p[0]), p[3], p[4]), []).append(p)


def matches(r, *, user_field: int, orientation: str | None):
    rows = by_key.get((r.time, r.source_computer, r.destination_computer), [])
    return [
        p for p in rows if p[user_field] == r.user and (orientation is None or p[7] == orientation)
    ]


diag = {}
for name, field, orient in (
    ("source_user_logon", 1, "LogOn"),
    ("destination_user_logon", 2, "LogOn"),
    ("source_user_any_orientation", 1, None),
    ("either_user_any_orientation", None, None),
):
    tally: Counter[str] = Counter()
    for r in records:
        if field is None:
            found = {tuple(p) for f in (1, 2) for p in matches(r, user_field=f, orientation=orient)}
        else:
            found = {tuple(p) for p in matches(r, user_field=field, orientation=orient)}
        n = len(found)
        tally["unique" if n == 1 else "ambiguous" if n > 1 else "unmatched"] += 1
    diag[name] = dict(tally)

matched_rows = [m for r in records for m in matches(r, user_field=1, orientation="LogOn")]
result_tokens = Counter(p[8] for p in matched_rows)
auth_types = Counter(p[5] for p in matched_rows)
logon_types = Counter(p[6] for p in matched_rows)
src_eq_dst_user = sum(1 for p in matched_rows if p[1] == p[2])
tuples = Counter((r.time, r.user, r.source_computer, r.destination_computer) for r in records)
days = Counter(r.time // 86400 + 1 for r in records)

summary = {
    "redteam_records": len(records),
    "redteam_distinct_tuples": len(tuples),
    "redteam_repeated_tuples": len(records) - len(tuples),
    "redteam_time_range": [min(r.time for r in records), max(r.time for r in records)],
    "redteam_records_per_day": dict(sorted(days.items())),
    "redteam_distinct_users": len({r.user for r in records}),
    "redteam_distinct_source_computers": len({r.source_computer for r in records}),
    "redteam_distinct_destination_computers": len({r.destination_computer for r in records}),
    "auth_lines_at_redteam_times": len(lines),
    "auth_lines_skipped_by_adapter": len(skipped),
    "evaluation_rule": {
        "rule": "time, source user@domain, source computer, destination computer; logon events",
        "unique": association.unique,
        "ambiguous": association.ambiguous,
        "unmatched": association.unmatched,
        "repeated_tuples": association.repeated_tuples,
        "redteam_events": sum(1 for v in association.labels.values() if v == "redteam"),
        "ambiguous_events": sum(1 for v in association.labels.values() if v == "ambiguous"),
    },
    "diagnostic_joins": diag,
    "matched_logon_rows": {
        "rows": len(matched_rows),
        "result_tokens": dict(result_tokens),
        "auth_types": dict(auth_types.most_common()),
        "logon_types": dict(logon_types.most_common()),
        "source_user_equals_destination_user": src_eq_dst_user,
    },
}
out.write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, indent=2))
