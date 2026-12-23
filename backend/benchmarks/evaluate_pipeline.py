"""Opt-in live pipeline evaluation on bundled synthetic logs.

This makes real, potentially billable LLM requests. No logs or generated
reports are written to the metric output. Never run on private incident data.
"""
import argparse
import json
from pathlib import Path
from time import perf_counter_ns

from benchmarks.evaluate_detection import SAMPLES, load_cases
from benchmarks.measure_throughput import percentile


def evaluate_pipeline(cases, repetitions, analyze, validate):
    rows = []
    for case in cases:
        logs = (SAMPLES / case["fixture"]).read_text()
        for _ in range(repetitions):
            timings = {}
            start = perf_counter_ns()
            try:
                result = validate(analyze(logs, stage_timings=timings))
                actual = {item["technique_id"] for item in result["mitre_mapping"]}
                row = {
                    "status": "ok",
                    "candidate_mapping_exact": actual == set(case["expected"]),
                    "nonempty_summary": bool(result["executive_summary"].strip()),
                    "nonempty_technical_report": bool(result["technical_report"].strip()),
                    "remediation_count": len(result["remediation_steps"]),
                }
            except Exception as exc:
                row = {"status": "error", "error_type": type(exc).__name__}
            rows.append({
                "case": case["id"],
                "elapsed_ms": (perf_counter_ns() - start) / 1_000_000,
                "stage_ms": timings,
                **row,
            })
    successful = [r for r in rows if r["status"] == "ok"]
    durations = [r["elapsed_ms"] for r in successful]
    return {
        "attempts": len(rows),
        "successful": len(successful),
        "failed": len(rows) - len(successful),
        "candidate_mapping_exact": sum(r["candidate_mapping_exact"] for r in successful),
        "complete_reports": sum(r["nonempty_summary"] and r["nonempty_technical_report"] for r in successful),
        "p50_success_ms": percentile(durations, 0.5) if durations else None,
        "p95_success_ms": percentile(durations, 0.95) if durations else None,
        "stage_p95_ms": {
            stage: percentile([r["stage_ms"][stage] for r in successful if stage in r["stage_ms"]], 0.95)
            for stage in sorted({stage for r in successful for stage in r["stage_ms"]})
        },
        "runs": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Confirm real API calls")
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not args.live:
        parser.error("Live mode sends billable requests. Pass --live to opt in.")
    if not 1 <= args.repetitions <= 10:
        parser.error("Repetitions must be between 1 and 10.")
    from llm_client import get_client
    from orchestrator import analyze_incident
    from schemas import ArgosResponse

    get_client()
    cases = [case for case in load_cases() if "fixture" in case]
    report = evaluate_pipeline(cases, args.repetitions, analyze_incident,
                               lambda x: ArgosResponse.model_validate(x).model_dump())
    output = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(output)
    print(output, end="")
    return int(report["failed"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
