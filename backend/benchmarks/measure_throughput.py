"""Reproducible local CPU benchmark for triage and deterministic mapping.

From backend: python -m benchmarks.measure_throughput --iterations 100
This does NOT include HTTP, persistence, or external LLM latency.
"""
import argparse
import json
import platform
from math import ceil
from pathlib import Path
from time import perf_counter_ns

from agents.triage_agent import run_triage_agent
from knowledge.mitre import map_to_mitre

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent.parent / "sample-data" / "brute_force_attack.txt"
MAX_PAYLOAD_CHARS = 20_000


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[max(0, ceil(len(ordered) * fraction) - 1)]


def make_workload(lines):
    incident = FIXTURE.read_text().strip().splitlines()
    if lines < len(incident):
        raise ValueError("Workload must fit the complete incident")
    noise = [
        f"2026-06-27 10:00:00 LOGIN_SUCCESS user=service{i} ip=10.1.{i // 256}.{i % 256}"
        for i in range(lines - len(incident))
    ]
    logs = "\n".join(noise + incident)
    if len(logs) > MAX_PAYLOAD_CHARS:
        raise ValueError("Workload exceeds Argos API payload limit")
    return logs


def benchmark(lines, iterations):
    logs = make_workload(lines)

    def process():
        return run_triage_agent(logs), map_to_mitre(logs)

    for _ in range(10):
        process()
    latencies_ms = []
    for _ in range(iterations):
        t0 = perf_counter_ns()
        triage, mapping = process()
        latencies_ms.append((perf_counter_ns() - t0) / 1_000_000)
    assert len(triage["timeline"]) == lines, "Unexpected event extraction count"
    assert {item["technique_id"] for item in mapping} == {
        "T1110", "T1078", "T1003.008", "T1041"
    }, "Unexpected mapping result"
    total_seconds = sum(latencies_ms) / 1000
    return {
        "events_per_payload": lines,
        "payload_chars": len(logs),
        "iterations": iterations,
        "events_processed": lines * iterations,
        "p50_ms": round(percentile(latencies_ms, 0.5), 4),
        "p95_ms": round(percentile(latencies_ms, 0.95), 4),
        "events_per_second": round(lines * iterations / total_seconds),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be positive")
    results = {
        "scope": "single-process, sequential CPU-only triage and mapping; synthetic logs",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "workloads": [benchmark(n, args.iterations) for n in (10, 50, 100, 200)],
    }
    output = json.dumps(results, indent=2) + "\n"
    if args.output:
        args.output.write_text(output)
    print(output, end="")


if __name__ == "__main__":
    main()
