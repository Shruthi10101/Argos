"""Development-scenario sweep for the Phase 1 slice (not a benchmark).

For each bundled scenario and each seed, runs the in-process platform and records the
investigation outcome. For the attack scenario it also runs two response paths: an insufficient
one (block only the brute-force source) and the correct one (block the C2 destination).

Usage, from backend/:  uv run python scripts/scenario_sweep.py [--seeds 1-50]

These scenarios were used to develop the detectors and hypotheses, so the results show the slice
behaves as designed on its development data; they say nothing about held-out performance
(docs/ROADMAP.md, Phase 2).
"""

import argparse
import os
import sys
from collections import Counter
from pathlib import Path

os.environ["PYTHON_DOTENV_DISABLED"] = "1"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from argos_api.platform import Platform  # noqa: E402
from argos_core.evidence import validate_evidence  # noqa: E402
from argos_ingestion.scenario import list_scenarios  # noqa: E402

C2, SOURCE = "91.234.33.20", "185.220.101.45"


def _evidence_problems(platform: Platform) -> int:
    inv = platform.investigator
    return len(
        validate_evidence(
            platform.events,
            detections=inv.detections.values(),
            hypotheses=[h for hs in inv.hypotheses.values() for h in hs],
            actions=inv.actions.values(),
            verifications=[v for vs in inv.verifications.values() for v in vs],
            edges=platform.graph.edges(),
        )
    )


def _response_path(seed: int, targets: list[str]) -> list[tuple[bool, str]]:
    """Approve and verify each target in turn: (incident verification passed, that action's own
    outcome) per step."""
    platform = Platform()
    info = platform.run_scenario("brute_force_c2", seed)
    results = []
    for target in targets:
        incident = next(iter(platform.investigator.incidents.values()))
        actions = {
            a.target: a for a in platform.investigator.incident_actions(incident.incident_id)
        }
        if target not in actions:
            results.append((False, "not proposed"))
            continue
        action_id = actions[target].action_id
        platform.approve(action_id, approver="sweep", reason="", generation_id=info.generation_id)
        result = platform.verify(incident.incident_id, generation_id=info.generation_id)
        outcome = next(o.outcome.value for o in result.action_outcomes if o.action_id == action_id)
        results.append((result.passed, outcome))
    return results


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", default="1-50", help="inclusive range, e.g. 1-50")
    low, high = (int(x) for x in parser.parse_args().seeds.split("-"))
    seeds = range(low, high + 1)
    print(f"seeds {low}-{high} ({len(seeds)} per scenario)\n")
    print(
        "scenario               outcome (incidents: verdicts)            count  evidence problems"
    )
    for scenario in list_scenarios():
        outcomes: Counter[str] = Counter()
        problems = 0
        for seed in seeds:
            platform = Platform()
            platform.run_scenario(scenario, seed)
            verdicts = sorted(v.value for v in platform.investigator.verdicts.values())
            outcomes[f"{len(verdicts)}: {', '.join(verdicts) or '-'}"] += 1
            problems += _evidence_problems(platform)
        for outcome, count in sorted(outcomes.items()):
            print(f"{scenario:22} {outcome:40} {count:5}  {problems}")

    paths = [_response_path(seed, [SOURCE, C2]) for seed in seeds]
    first_failed = sum(not p[0][0] for p in paths)
    then_resolved = sum(p[1][0] for p in paths)
    source_outcomes = Counter(p[0][1] for p in paths)
    c2_outcomes = Counter(p[1][1] for p in paths)
    print(
        f"\nbrute_force_c2 response: block {SOURCE} only -> verification failed on "
        f"{first_failed}/{len(paths)} seeds; then block {C2} -> resolved on "
        f"{then_resolved}/{len(paths)} seeds"
    )
    print(f"  own outcome of the {SOURCE} block: {dict(sorted(source_outcomes.items()))}")
    print(f"  own outcome of the {C2} block:     {dict(sorted(c2_outcomes.items()))}")


if __name__ == "__main__":
    main()
