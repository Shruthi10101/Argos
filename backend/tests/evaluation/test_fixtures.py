"""PR #2 technique-mapping fixtures (docs/EVALUATION.md §3.4, §7.9): preserved bytes, the
``synthetic-timestamp-v1`` transformation, metrics by hand, and both inputs kept apart."""

import hashlib
import json
import shutil

import pytest
from argos_evaluation import cli
from argos_evaluation.fixtures import (
    DISCLOSURE,
    FIXTURES,
    HASHES,
    CaseResult,
    FixtureError,
    aggregate,
    evaluate_fixtures,
    load_cases,
    render_fixtures,
    synthetic_timestamp_v1,
)


def test_fixture_bytes_match_the_recorded_pr2_hashes():
    for relative, digest in HASHES.items():
        assert hashlib.sha256((FIXTURES / relative).read_bytes()).hexdigest() == digest


@pytest.mark.parametrize("relative", sorted(HASHES))
def test_a_changed_fixture_file_is_refused(tmp_path, relative):
    root = tmp_path / "pr2"
    shutil.copytree(FIXTURES, root)
    with (root / relative).open("ab") as handle:
        handle.write(b" ")
    with pytest.raises(FixtureError, match="differs from the recorded PR #2 bytes"):
        load_cases(root)


def test_labels_are_preserved_unchanged():
    cases = load_cases()
    raw = json.loads((FIXTURES / "detection_cases.json").read_text())
    assert len(cases) == len(raw) == 22
    assert [c.case_id for c in cases] == [item["id"] for item in raw]
    assert [list(c.expected) for c in cases] == [item["expected"] for item in raw]
    assert sum(len(c.expected) for c in cases) == 20
    # unsupported techniques stay in the labels
    labelled = {t for c in cases for t in c.expected}
    assert {"T1003.008", "T1005", "T1052", "T1041"} <= labelled
    assert [c.source for c in cases[:3]] == [
        "brute_force_attack.txt",
        "insider_threat.txt",
        "malware_beacon.txt",
    ]


# --- synthetic-timestamp-v1 ---------------------------------------------------------------------


def test_transformation_hand_examples():
    assert synthetic_timestamp_v1("A\nB") == "2026-01-01 00:00:00 A\n2026-01-01 00:00:01 B"
    # an existing timestamp is kept, and still counts towards k
    assert synthetic_timestamp_v1("2026-06-28 03:02:14 X\nY") == (
        "2026-06-28 03:02:14 X\n2026-01-01 00:00:01 Y"
    )
    # empty lines stay empty and count; a trailing newline is kept
    assert synthetic_timestamp_v1("A\n\nB\n") == (
        "2026-01-01 00:00:00 A\n\n2026-01-01 00:00:02 B\n"
    )
    # the rest of the line is never altered, case and spacing included
    assert synthetic_timestamp_v1("failed_login USER=ALICE  IP=1") == (
        "2026-01-01 00:00:00 failed_login USER=ALICE  IP=1"
    )


def test_transformation_is_idempotent_and_leaves_timestamped_cases_unchanged():
    for case in load_cases():
        once = synthetic_timestamp_v1(case.text)
        assert synthetic_timestamp_v1(once) == once
        if case.source != "inline":
            assert once == case.text


# --- metrics (§7.9) ---------------------------------------------------------------------------


def _result(case_id, expected, predicted):
    e, p = set(expected), set(predicted)
    return CaseResult(
        case_id=case_id,
        lines=1,
        parsed_events=1,
        expected=tuple(sorted(e)),
        predicted=tuple(sorted(p)),
        true_positives=len(e & p),
        false_positives=tuple(sorted(p - e)),
        false_negatives=tuple(sorted(e - p)),
        exact_match=e == p,
    )


def test_micro_metrics_hand_calculated():
    form = aggregate(
        "x",
        [
            _result("a", ["T1", "T2"], ["T1", "T3"]),  # TP 1, FP 1, FN 1
            _result("b", ["T1"], ["T1"]),  # TP 1, exact
            _result("c", [], []),  # exact, nothing to count
        ],
    )
    assert (form.true_positives, form.false_positives, form.false_negatives) == (2, 1, 1)
    assert form.micro_precision.value == pytest.approx(2 / 3)
    assert form.micro_recall.value == pytest.approx(2 / 3)
    assert form.micro_f1.value == pytest.approx(2 / 3)
    assert (form.exact_match.numerator, form.exact_match.denominator) == (2, 3)


def test_undefined_ratios_are_undefined_not_zero():
    form = aggregate("x", [_result("a", ["T1"], [])])
    assert form.micro_precision.value is None  # PR #2 reported 0.0 here
    assert form.micro_recall.value == 0.0
    assert form.micro_f1.value is None


# --- the pipeline on both inputs --------------------------------------------------------------


@pytest.fixture(scope="module")
def result():
    return evaluate_fixtures()


def test_original_and_transformed_are_reported_separately(result):
    # Phase 1 parses only timestamped lines: the three sample-data cases (6 lines each)
    assert result.original.cases_with_parsed_events == 3
    assert [c.parsed_events for c in result.original.per_case[:3]] == [6, 6, 6]
    assert result.transformed.cases_with_parsed_events == 22
    assert result.original.cases == result.transformed.cases == 22
    # misses are kept: every labelled technique is counted as TP or FN in both inputs
    for form in (result.original, result.transformed):
        assert form.true_positives + form.false_negatives == 20


def test_result_is_deterministic_and_carries_the_disclosure(result, tmp_path):
    assert evaluate_fixtures() == result
    report = render_fixtures(result)
    assert DISCLOSURE in report and "never pooled" in report
    assert cli.main(["fixtures", "--out", str(tmp_path)]) == 0
    assert (tmp_path / "report.md").read_text() == report
    assert json.loads((tmp_path / "result.json").read_text())["transformation"] == (
        "synthetic-timestamp-v1"
    )
