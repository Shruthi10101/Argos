"""Manifest integrity, CLI boundaries, provenance and determinism."""

import json
import re
import shutil

import pytest
import yaml
from argos_evaluation import cli
from argos_evaluation.evaluate import evaluate, measure
from argos_evaluation.manifest import (
    DATA,
    ManifestError,
    load_manifest,
    refresh_manifest,
)
from argos_evaluation.report import render
from argos_evaluation.schema import DISCLOSURE, EvaluationResult


@pytest.fixture
def data_copy(tmp_path):
    target = tmp_path / "data"
    shutil.copytree(DATA, target)
    return target


def test_development_manifest_matches_its_files():
    manifest = load_manifest("development")
    assert manifest.status == "open"
    assert {e.spec.bundled for e in manifest.variants if e.spec.bundled} == {
        "brute_force_c2",
        "admin_typo_lookalike",
        "background_only",
    }
    assert manifest.seeds.values() == list(range(1, 21))


def test_tampered_label_file_is_refused(data_copy):
    path = data_copy / "development/brute_force_c2.labels.yaml"
    path.write_text(path.read_text().replace("malicious: true", "malicious: false"))
    with pytest.raises(ManifestError, match="label file hash"):
        load_manifest("development", data_copy)


def test_tampered_manifest_listing_is_refused(data_copy):
    path = data_copy / "manifests/development.yaml"
    path.write_text(path.read_text().replace("last: 20", "last: 21"))
    with pytest.raises(ManifestError, match="manifest hash"):
        load_manifest("development", data_copy)


def test_refresh_refuses_sealed_manifests(data_copy):
    path = data_copy / "manifests/development.yaml"
    raw = yaml.safe_load(path.read_text())
    raw["status"] = "sealed"
    path.write_text(yaml.safe_dump(raw))
    with pytest.raises(ManifestError, match="refusing"):
        refresh_manifest("development", data_copy)


def test_refresh_is_stable(data_copy):
    before = (data_copy / "manifests/development.yaml").read_text()
    refresh_manifest("development", data_copy)
    assert (data_copy / "manifests/development.yaml").read_text() == before


def test_missing_held_out_manifest_is_a_clean_error():
    with pytest.raises(ManifestError, match="missing"):
        load_manifest("held-out")


@pytest.mark.parametrize(
    "argv",
    [
        ["eval", "--split", "development", "--live"],
        ["eval", "--split", "held-out"],
        ["eval", "--split", "held-out", "--phase-gate"],  # no sealed manifest exists
        ["eval", "--split", "public"],
    ],
)
def test_cli_refuses_out_of_scope_runs(argv, capsys):
    assert cli.main(argv) == 2
    assert capsys.readouterr().err.strip()


def test_cli_writes_result_and_report(tmp_path):
    assert (
        cli.main(["eval", "--split", "development", "--seeds", "1-2", "--out", str(tmp_path)]) == 0
    )
    result = EvaluationResult.model_validate_json((tmp_path / "result.json").read_text())
    report = (tmp_path / "report.md").read_text()
    assert result.overall.sample_sizes.runs == 2 * len(load_manifest("development").variants)
    assert DISCLOSURE in report
    assert report == render(result)
    assert not (tmp_path / "timings.json").exists()


def test_provenance_is_complete():
    p = evaluate("development", seeds=[1]).provenance
    assert re.fullmatch(r"[0-9a-f]{40}|unknown", p.git_commit)
    assert re.fullmatch(r"[0-9a-f]{64}", p.uv_lock_sha256)
    assert re.fullmatch(r"[0-9a-f]{64}", p.manifest_sha256)
    assert p.packages["argos-evaluation"] != "not installed" or p.packages
    variants = len(load_manifest("development").variants)  # a spec and a label file each
    assert len(p.files) == 2 * variants and all(
        re.fullmatch(r"[0-9a-f]{64}", h) for h in p.files.values()
    )
    assert p.seeds == (1,) and p.split == "development" and p.python_version


def test_results_are_deterministic():
    first = evaluate("development", seeds=[1, 2])
    second = evaluate("development", seeds=[1, 2])
    dump = lambda r: json.dumps(r.model_dump(mode="json"), sort_keys=True)  # noqa: E731
    assert dump(first) == dump(second)


def test_timings_are_separate_from_results():
    timings = measure("development", seeds=[1], repetitions=2)
    assert len(timings.seconds_per_repetition) == 2
    assert timings.runs_per_repetition == len(load_manifest("development").variants)
    assert "timings" not in EvaluationResult.model_fields


def test_compare_ignores_provenance_only(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    assert cli.main(["eval", "--split", "development", "--seeds", "1", "--out", str(a)]) == 0
    assert cli.main(["eval", "--split", "development", "--seeds", "1", "--out", str(b)]) == 0
    assert cli.main(["compare", str(a / "result.json"), str(b / "result.json")]) == 0
    data = json.loads((b / "result.json").read_text())
    data["overall"]["sample_sizes"]["runs"] = 99
    (b / "result.json").write_text(json.dumps(data))
    assert cli.main(["compare", str(a / "result.json"), str(b / "result.json")]) == 1
