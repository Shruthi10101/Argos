from benchmarks.evaluate_detection import load_cases
from benchmarks.evaluate_pipeline import evaluate_pipeline
from benchmarks.measure_throughput import benchmark, percentile


def test_percentile_nearest_rank():
    assert percentile([4, 1, 2, 3], 0.5) == 2
    assert percentile([4, 1, 2, 3], 0.95) == 4


def test_throughput_counts_processed_events():
    result = benchmark(10, 2)
    assert result["events_processed"] == 20
    assert result["events_per_second"] > 0
    assert result["p95_ms"] >= result["p50_ms"]


def test_pipeline_evaluation_tracks_success_and_failure_without_sensitive_output():
    calls = 0

    def analyze(logs, *, stage_timings):
        nonlocal calls
        calls += 1
        stage_timings["triage"] = 1.5
        if calls == 2:
            raise RuntimeError("sensitive text should not be reported")
        return {
            "mitre_mapping": [{"technique_id": i} for i in ["T1110", "T1078", "T1003.008", "T1041"]],
            "executive_summary": "summary",
            "technical_report": "technical",
            "remediation_steps": ["a"],
        }

    report = evaluate_pipeline(load_cases()[:1], 2, analyze, lambda x: x)
    assert report["attempts"] == 2
    assert report["successful"] == report["failed"] == 1
    assert report["candidate_mapping_exact"] == report["complete_reports"] == 1
    assert report["stage_p95_ms"]["triage"] == 1.5
    assert report["runs"][1]["error_type"] == "RuntimeError"
    assert "sensitive text" not in repr(report)
    assert "summary" not in report["runs"][0].values()
