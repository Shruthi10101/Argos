"""Measure deterministic MITRE mapping on versioned synthetic log fixtures.

Run from backend: python -m benchmarks.evaluate_detection
No credentials, network, or LLM required.
"""
import argparse
import json
from pathlib import Path
from statistics import median
from time import perf_counter_ns

from knowledge.mitre import map_to_mitre

HERE = Path(__file__).resolve().parent
SAMPLES = HERE.parent.parent / "sample-data"


def divide(a, b):
    return a / b if b else 0.0


def evaluate(cases, mapper=map_to_mitre):
    tp = fp = fn = 0
    results = []
    durations = []
    for case in cases:
        logs = (SAMPLES / case["fixture"]).read_text() if "fixture" in case else case["logs"]
        expected = set(case["expected"])
        start = perf_counter_ns()
        actual = {item["technique_id"] for item in mapper(logs)}
        durations.append((perf_counter_ns() - start) / 1_000_000)
        tp += len(actual & expected)
        fp += len(actual - expected)
        fn += len(expected - actual)
        results.append({
            "id": case["id"],
            "expected": sorted(expected),
            "actual": sorted(actual),
            "false_positives": sorted(actual - expected),
            "false_negatives": sorted(expected - actual),
            "exact_match": actual == expected,
        })
    precision = divide(tp, tp + fp)
    recall = divide(tp, tp + fn)
    exact = sum(result["exact_match"] for result in results)
    return {
        "cases": len(cases),
        "exact_matches": exact,
        "exact_match_rate": divide(exact, len(cases)),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "micro_precision": precision,
        "micro_recall": recall,
        "micro_f1": divide(2 * precision * recall, precision + recall),
        "median_mapper_latency_ms": median(durations) if durations else 0,
        "results": results,
    }


def load_cases():
    return json.loads((HERE / "detection_cases.json").read_text())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--strict", action="store_true", help="Exit nonzero on any mismatch")
    args = parser.parse_args()
    report = evaluate(load_cases())
    output = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(output)
    print(output, end="")
    return int(args.strict and report["exact_matches"] != report["cases"])


if __name__ == "__main__":
    raise SystemExit(main())
