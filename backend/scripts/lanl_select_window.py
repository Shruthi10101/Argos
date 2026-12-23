"""Choose the public LANL evaluation window (docs/evaluation/public-lanl/README.md).

    uv run python scripts/lanl_select_window.py HOURS REDTEAM --budget 1750000 --out FILE

Inputs are only the archive's hourly record index (``auth-hours.txt`` from
``lanl_profile_auth.sh``: hour, records, first line) and the red-team times. No detector output
is read. Rule, fixed before any detector ran on the chosen window:

* candidates are runs of consecutive whole hours, ``[h * 3600, (h + k) * 3600)``, whose records
  total at most the budget (the budget comes from the resource pilots' memory measurements);
* the window holds the most red-team records; ties go to fewer records, then the earliest.
"""

import argparse
import json
from pathlib import Path


def choose(hours: dict[int, int], redteam: list[int], budget: int) -> dict[str, int]:
    labels: dict[int, int] = {}
    for seconds in redteam:
        labels[seconds // 3600] = labels.get(seconds // 3600, 0) + 1
    first, last = min(hours), max(hours)
    best: tuple[int, int, int, int] | None = None  # (-labels, records, start, end)
    for start in range(first, last + 1):
        records = found = 0
        for end in range(start, last + 1):
            records += hours.get(end, 0)
            if records > budget:
                break
            found += labels.get(end, 0)
            key = (-found, records, start, end + 1)
            if best is None or key < best:
                best = key
    if best is None:
        raise SystemExit("no whole hour fits the budget")
    found, records, start, end = -best[0], best[1], best[2], best[3]
    return {
        "from_time": start * 3600,
        "to_time": end * 3600,
        "hours": end - start,
        "records": records,
        "redteam_records": found,
        "budget": budget,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("hours", type=Path)
    parser.add_argument("redteam", type=Path)
    parser.add_argument("--budget", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    hours = {}
    for line in args.hours.read_text().splitlines():
        _, hour, records, _first = line.split()
        hours[int(hour)] = int(records)
    redteam = [int(line.split(",")[0]) for line in args.redteam.read_text().splitlines() if line]
    chosen = choose(hours, redteam, args.budget)
    args.out.write_text(json.dumps(chosen, indent=2) + "\n")
    print(json.dumps(chosen, indent=2))


if __name__ == "__main__":
    main()
