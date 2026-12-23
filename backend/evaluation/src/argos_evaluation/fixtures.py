"""PR #2 technique-mapping fixtures (docs/EVALUATION.md §3.4, §5.3, §7.9).

The 22 cases and the three sample-data files are copied byte for byte from
``origin/upgrade/detection-benchmark`` at ``3fad28b``; their SHA-256 hashes are recorded below and
checked before any case is read. Labels (expected technique sets) are never edited.

Each case is scored twice, and the two results are never pooled:

* **original**: the case text as PR #2 stored it;
* **transformed** by ``synthetic-timestamp-v1``: each non-empty line without a leading
  ``YYYY-MM-DD HH:MM:SS`` timestamp gets ``2026-01-01 00:00:00`` plus *k* seconds, *k* being the
  line's zero-based index within its case. Lines that already start with a timestamp, and empty
  lines (which carry nothing to parse), are unchanged; the rest of a line is never altered.

The system under test is the Phase 1 batch pipeline (``argos_api.analyze.run_batch``): the
predicted set of a case is the union of the ``technique_id`` of every technique candidate on its
detections. PR #2 scored the v1
keyword mapper instead; its numbers are not comparable with these.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

from argos_api.analyze import run_batch
from pydantic import BaseModel, ConfigDict

from argos_evaluation.manifest import DATA
from argos_evaluation.ratios import F1, Ratio, f1, ratio

FIXTURES = DATA / "fixtures" / "pr2"
SOURCE = "origin/upgrade/detection-benchmark@3fad28b87fcdcd31ea21630ce6f489c36b62c88c"
HASHES = {
    "detection_cases.json": "e458143fae802e7131c0ad2fafc5b47e112126fa1a7663a1938a94151500c920",
    "sample-data/brute_force_attack.txt": (
        "ea818da20d18cecf81f4b1e027e3abddb2d22e3132f654d3c5f4eb0cdf542e0a"
    ),
    "sample-data/insider_threat.txt": (
        "dae7884fa2955a1e4c68826ee04390e8dc6ff1a7cbe96b66cf951341098e19b8"
    ),
    "sample-data/malware_beacon.txt": (
        "2023d929d572dc98d2397784ef7f4508a6a6714e1bf1a345d476111814585420"
    ),
}
TRANSFORMATION = "synthetic-timestamp-v1"
BASE_TIME = datetime(2026, 1, 1)  # noqa: DTZ001 - a fixed, naive log timestamp
LEADING_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
SCHEMA_VERSION = "1"
DISCLOSURE = (
    "Synthetic timestamps make these cases parseable. They cannot validate temporal detection "
    "quality: spacing, ordering windows and periodicity in these cases are artefacts of the "
    "transformation."
)
LABEL_NOTE = (
    "Labels are the technique sets PR #2 expected from the v1 keyword mapper's view of each "
    "text, unchanged. Techniques without a Phase 1 detector (e.g. T1003.008, T1005, T1052, "
    "T1041) and cases below Phase 1 thresholds are reported as misses, not removed."
)


class FixtureError(ValueError):
    """A fixture file is missing or differs from the recorded PR #2 bytes."""


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Case(_Model):
    case_id: str
    source: str  # fixture file name, or "inline"
    text: str
    expected: tuple[str, ...]


class CaseResult(_Model):
    case_id: str
    lines: int
    parsed_events: int
    expected: tuple[str, ...]
    predicted: tuple[str, ...]
    true_positives: int
    false_positives: tuple[str, ...]
    false_negatives: tuple[str, ...]
    exact_match: bool


class InputResult(_Model):
    """Technique mapping over every case for one input form (original or transformed)."""

    input: str
    cases: int
    cases_with_parsed_events: int
    true_positives: int
    false_positives: int
    false_negatives: int
    micro_precision: Ratio
    micro_recall: Ratio
    micro_f1: F1
    exact_match: Ratio
    per_case: tuple[CaseResult, ...]


class TechniqueMappingResult(_Model):
    schema_version: str
    source: str
    files: dict[str, str]
    transformation: str
    disclosure: str
    label_note: str
    system_under_test: str
    original: InputResult
    transformed: InputResult


def _read(relative: str, root: Path) -> bytes:
    path = root / relative
    if not path.is_file():
        raise FixtureError(f"missing fixture file {relative}")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != HASHES[relative]:
        raise FixtureError(f"fixture file {relative} differs from the recorded PR #2 bytes")
    return data


def load_cases(root: Path = FIXTURES) -> list[Case]:
    """The 22 cases, after every file's hash is checked."""
    samples = {
        name: _read(name, root).decode("utf-8") for name in HASHES if name.startswith("sample-")
    }
    raw = json.loads(_read("detection_cases.json", root))
    cases = []
    for item in raw:
        if "fixture" in item:
            source = item["fixture"]
            text = samples[f"sample-data/{source}"]
        else:
            source, text = "inline", item["logs"]
        cases.append(
            Case(case_id=item["id"], source=source, text=text, expected=tuple(item["expected"]))
        )
    return cases


def synthetic_timestamp_v1(text: str) -> str:
    """Prefix each non-empty line lacking a leading timestamp with ``2026-01-01 00:00:00`` + k s,
    k = the line's zero-based index in the case. Line endings and line content are kept."""
    lines = text.split("\n")
    out = []
    for k, line in enumerate(lines):
        if line.strip() and not LEADING_TIMESTAMP.match(line):
            stamp = (BASE_TIME + timedelta(seconds=k)).strftime("%Y-%m-%d %H:%M:%S")
            line = f"{stamp} {line}"
        out.append(line)
    return "\n".join(out)


def predicted_techniques(text: str) -> tuple[set[str], int]:
    analysis = run_batch(text)
    found = {t.technique_id for d in analysis.detections for t in d.techniques}
    return found, len(analysis.events)


def score_case(case: Case, predicted: set[str], parsed_events: int) -> CaseResult:
    expected = set(case.expected)
    return CaseResult(
        case_id=case.case_id,
        lines=len([line for line in case.text.split("\n") if line.strip()]),
        parsed_events=parsed_events,
        expected=tuple(sorted(expected)),
        predicted=tuple(sorted(predicted)),
        true_positives=len(predicted & expected),
        false_positives=tuple(sorted(predicted - expected)),
        false_negatives=tuple(sorted(expected - predicted)),
        exact_match=predicted == expected,
    )


def aggregate(name: str, results: list[CaseResult]) -> InputResult:
    tp = sum(r.true_positives for r in results)
    fp = sum(len(r.false_positives) for r in results)
    fn = sum(len(r.false_negatives) for r in results)
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    return InputResult(
        input=name,
        cases=len(results),
        cases_with_parsed_events=sum(1 for r in results if r.parsed_events),
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        micro_precision=precision,
        micro_recall=recall,
        micro_f1=f1(precision, recall),
        exact_match=ratio(sum(r.exact_match for r in results), len(results)),
        per_case=tuple(results),
    )


def evaluate_fixtures(root: Path = FIXTURES) -> TechniqueMappingResult:
    cases = load_cases(root)
    forms: dict[str, list[CaseResult]] = {"original": [], "transformed": []}
    for case in cases:
        for name, text in (
            ("original", case.text),
            ("transformed", synthetic_timestamp_v1(case.text)),
        ):
            predicted, parsed = predicted_techniques(text)
            forms[name].append(score_case(case, predicted, parsed))
    return TechniqueMappingResult(
        schema_version=SCHEMA_VERSION,
        source=SOURCE,
        files=dict(sorted(HASHES.items())),
        transformation=TRANSFORMATION,
        disclosure=DISCLOSURE,
        label_note=LABEL_NOTE,
        system_under_test="argos_api.analyze.run_batch (Phase 1 batch pipeline); predicted set = "
        "union of technique_id over every technique candidate of each detection in a case",
        original=aggregate("original", forms["original"]),
        transformed=aggregate("transformed", forms["transformed"]),
    )


def _r(r: Ratio) -> str:
    if r.value is None:
        return f"undefined ({r.undefined}; {r.numerator}/{r.denominator})"
    return f"{r.value:.3f} ({r.numerator}/{r.denominator})"


def render_fixtures(result: TechniqueMappingResult) -> str:
    lines = [
        "# Argos evaluation: PR #2 technique-mapping fixtures",
        "",
        f"> {result.disclosure}",
        "",
        f"> {result.label_note}",
        "",
        f"- Source: `{result.source}` (files copied byte for byte; hashes checked).",
        f"- System under test: {result.system_under_test}.",
        f"- Transformation for the second input: `{result.transformation}`.",
        f"- Result schema version {result.schema_version}.",
        "",
        "Original and transformed inputs are reported separately and never pooled. An undefined "
        "ratio is undefined, not 0 (PR #2 reported 0.0).",
        "",
        "| Input | Cases parsed | TP | FP | FN | Micro precision | Micro recall | Micro F1 | "
        "Exact match |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for form in (result.original, result.transformed):
        f1_text = "undefined" if form.micro_f1.value is None else f"{form.micro_f1.value:.3f}"
        lines.append(
            f"| {form.input} | {form.cases_with_parsed_events}/{form.cases} | "
            f"{form.true_positives} | {form.false_positives} | {form.false_negatives} | "
            f"{_r(form.micro_precision)} | {_r(form.micro_recall)} | {f1_text} | "
            f"{_r(form.exact_match)} |"
        )
    for form in (result.original, result.transformed):
        lines += [
            "",
            f"## Per case: {form.input}",
            "",
            "| Case | Events parsed | Expected | Predicted | FP | FN | Exact |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for c in form.per_case:
            lines.append(
                f"| {c.case_id} | {c.parsed_events} | {', '.join(c.expected) or '–'} | "
                f"{', '.join(c.predicted) or '–'} | {', '.join(c.false_positives) or '–'} | "
                f"{', '.join(c.false_negatives) or '–'} | {'yes' if c.exact_match else 'no'} |"
            )
    return "\n".join(lines) + "\n"
