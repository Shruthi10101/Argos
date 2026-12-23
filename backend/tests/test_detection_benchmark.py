from benchmarks.evaluate_detection import evaluate, load_cases
from knowledge.mitre import map_to_mitre


def test_versioned_detection_benchmark():
    report = evaluate(load_cases())
    assert report["cases"] == 22
    assert report["exact_matches"] == report["cases"], [
        row for row in report["results"] if not row["exact_match"]
    ]


def test_evaluation_counts_false_positives_and_false_negatives():
    cases = [{"id": "test", "logs": "test", "expected": ["T1110", "T1078"]}]
    report = evaluate(cases, mapper=lambda _: [
        {"technique_id": "T1110"}, {"technique_id": "T1052"}
    ])
    assert report["true_positives"] == 1
    assert report["false_positives"] == 1
    assert report["false_negatives"] == 1
    assert report["micro_precision"] == report["micro_recall"] == report["micro_f1"] == 0.5
    assert report["exact_matches"] == 0


def test_correlated_mapping_reports_evidence_lines():
    logs = "FAILED_LOGIN user=alice ip=192.0.2.1\nLOGIN_SUCCESS user=alice ip=192.0.2.1"
    result = next(t for t in map_to_mitre(logs) if t["technique_id"] == "T1078")
    assert "supporting log lines: 1, 2" in result["reason"]
