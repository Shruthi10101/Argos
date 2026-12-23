"""Held-out safeguards (docs/EVALUATION.md §3.3): identity, exposure history, split integrity,
sealing and gate execution.

No held-out scenario exists. These tests build a throwaway "held-out" manifest in a temporary
directory from a renamed copy of a development spec, purely to exercise the checks; it is never
committed and never evaluated as held-out data.
"""

import shutil
from datetime import date

import pytest
import yaml
from argos_evaluation import provenance
from argos_evaluation.evaluate import evaluate
from argos_evaluation.heldout import (
    check_gate_ready,
    check_split_integrity,
    dataset_identity,
    exposure_path,
    mark_exposed,
    normalised_structure,
    read_exposures,
    record_exposure,
    seal_manifest,
    spec_entities,
)
from argos_evaluation.manifest import (
    DATA,
    ManifestError,
    SpecRef,
    listing_hash,
    load_manifest,
    load_variants,
    refresh_manifest,
    sha256_bytes,
    spec_bytes,
)
from argos_ingestion.scenario import ScenarioSpec

BASE = "development/dev-cbf-03"
FIXTURE = "ho-fixture"


def _rename_map(spec: ScenarioSpec) -> dict[str, str]:
    entities = spec_entities(spec)
    mapping = {h: f"ho-{h}" for h in entities["hostnames"]}
    mapping |= {u: f"ho{u}" for u in entities["user names"]}
    mapping |= {ip: f"5.188.10.{k + 1}" for k, ip in enumerate(sorted(entities["external IPs"]))}
    return mapping


def _rename(value, mapping):
    if isinstance(value, dict):
        return {k: _rename(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [_rename(v, mapping) for v in value]
    return mapping.get(value, value) if isinstance(value, str) else value


def _build(data, *, rename=True, change=True, seeds=(10001, 10002)):
    """Write an open held-out manifest with one variant derived from a development spec."""
    base = ScenarioSpec.model_validate(yaml.safe_load((data / f"{BASE}.yaml").read_text()))
    mapping = _rename_map(base) if rename else {}
    raw = _rename(base.model_dump(mode="json"), mapping)
    raw["scenario_id"] = FIXTURE
    if change:
        raw["actors"][0]["failed_attempts"] += 1
    labels = _rename(yaml.safe_load((data / f"{BASE}.labels.yaml").read_text()), mapping)
    labels |= {"variant_id": FIXTURE, "split": "held-out"}
    folder = data / "held-out"
    folder.mkdir(exist_ok=True)
    (folder / f"{FIXTURE}.yaml").write_text(yaml.safe_dump(raw, sort_keys=False))
    (folder / f"{FIXTURE}.labels.yaml").write_text(yaml.safe_dump(labels, sort_keys=False))
    spec_ref = SpecRef(path=f"held-out/{FIXTURE}.yaml")
    entry: dict[str, object] = {
        "labels": f"held-out/{FIXTURE}.labels.yaml",
        "labels_sha256": sha256_bytes((folder / f"{FIXTURE}.labels.yaml").read_bytes()),
        "spec": {"path": f"held-out/{FIXTURE}.yaml"},
    }
    entry["spec_sha256"] = sha256_bytes(spec_bytes(spec_ref, data))
    fields: dict[str, object] = {
        "split": "held-out",
        "status": "open",
        "seeds": {"first": seeds[0], "last": seeds[1]},
        "variants": [entry],
    }
    fields["manifest_sha256"] = listing_hash(fields)
    (data / "manifests" / "held-out.yaml").write_text(yaml.safe_dump(fields, sort_keys=False))


@pytest.fixture
def data(tmp_path):
    target = tmp_path / "data"
    shutil.copytree(DATA, target)
    return target


def _integrity(data):
    dev, held = load_manifest("development", data), load_manifest("held-out", data)
    check_split_integrity(dev, load_variants(dev, data), held, load_variants(held, data))


# --- dataset identity ---------------------------------------------------------------------------


def test_identity_ignores_status_and_follows_content(data):
    _build(data)
    opened = load_manifest("held-out", data)
    sealed = seal_manifest("held-out", data)
    assert sealed.status == "sealed" and sealed.manifest_sha256 != opened.manifest_sha256
    assert dataset_identity(sealed) == dataset_identity(opened)
    _build(data, seeds=(10001, 10003))
    assert dataset_identity(load_manifest("held-out", data)) != dataset_identity(opened)


def test_development_identity_is_stable():
    first = dataset_identity(load_manifest("development"))
    assert first == dataset_identity(load_manifest("development")) and len(first) == 64


# --- exposure history ---------------------------------------------------------------------------


def test_exposure_history_is_append_only_and_chained(data):
    for k in range(2):
        record_exposure(
            "held-out", f"id{k}", on=date(2026, 12, 22), commit="c", command=["x"], data=data
        )
    entries = read_exposures("held-out", data)
    assert [e.dataset_identity for e in entries] == ["id0", "id1"]
    path = exposure_path("held-out", data)
    lines = path.read_text().splitlines()
    path.write_text(lines[0].replace("id0", "idX") + "\n" + lines[1] + "\n")  # edit an entry
    with pytest.raises(ManifestError, match="line 2 breaks the chain"):
        read_exposures("held-out", data)
    path.write_text(lines[1] + "\n")  # delete the first entry
    with pytest.raises(ManifestError, match="line 1 breaks the chain"):
        read_exposures("held-out", data)


# --- split integrity ----------------------------------------------------------------------------


def test_an_independent_fixture_passes_integrity(data):
    _build(data)
    _integrity(data)


def test_seeds_must_be_disjoint_and_high(data):
    _build(data, seeds=(5, 30))
    with pytest.raises(ManifestError, match="start at 10001"):
        _integrity(data)


def test_entities_must_be_disjoint_from_development(data):
    _build(data, rename=False)
    with pytest.raises(ManifestError, match="shares hostnames with the development split"):
        _integrity(data)


def test_a_renamed_copy_is_structurally_identical(data):
    _build(data, change=False)
    with pytest.raises(
        ManifestError, match="structurally identical to development variant dev-cbf-03"
    ):
        _integrity(data)


def test_normalised_structure_ignores_names_but_not_parameters():
    base = ScenarioSpec.model_validate(yaml.safe_load((DATA / f"{BASE}.yaml").read_text()))
    renamed = ScenarioSpec.model_validate(
        _rename(base.model_dump(mode="json"), _rename_map(base)) | {"scenario_id": "other"}
    )
    assert normalised_structure(renamed) == normalised_structure(base)
    changed = base.model_dump(mode="json")
    changed["actors"][0]["failed_attempts"] += 1
    assert normalised_structure(ScenarioSpec.model_validate(changed)) != normalised_structure(base)


# --- sealing and gate execution -----------------------------------------------------------------


def test_sealing_rules(data):
    with pytest.raises(ManifestError, match="only a held-out manifest is sealed"):
        seal_manifest("development", data)
    _build(data)
    seal_manifest("held-out", data)
    with pytest.raises(ManifestError, match="only an open manifest is sealed"):
        seal_manifest("held-out", data)
    with pytest.raises(ManifestError, match="refusing to rewrite"):
        refresh_manifest("held-out", data)


def test_a_structural_copy_cannot_be_sealed(data):
    _build(data, change=False)
    with pytest.raises(ManifestError, match="structurally identical"):
        seal_manifest("held-out", data)
    assert load_manifest("held-out", data).status == "open"


def test_gate_conditions(data):
    _build(data)
    opened = load_manifest("held-out", data)
    with pytest.raises(ManifestError, match="phase gate"):
        check_gate_ready(opened, phase_gate=False, dirty_paths=(), data=data)
    with pytest.raises(ManifestError, match="must be sealed"):
        check_gate_ready(opened, phase_gate=True, dirty_paths=(), data=data)
    sealed = seal_manifest("held-out", data)
    assert check_gate_ready(sealed, phase_gate=True, dirty_paths=(), data=data) == 0
    for dirty in (
        "backend/evaluation/data/manifests/held-out.yaml",
        "backend/evaluation/data/held-out/",
    ):
        with pytest.raises(ManifestError, match="uncommitted or modified"):
            check_gate_ready(sealed, phase_gate=True, dirty_paths=(dirty,), data=data)


def test_gate_run_records_exposure_and_requires_acknowledgement(data, monkeypatch):
    monkeypatch.setattr(provenance, "git_state", lambda: ("abc", False, ()))
    _build(data)
    with pytest.raises(ManifestError, match="must be sealed"):
        evaluate("held-out", data=data, phase_gate=True, seeds=[10001])
    seal_manifest("held-out", data)
    with pytest.raises(ManifestError, match="phase gate"):
        evaluate("held-out", data=data, seeds=[10001])
    first = evaluate("held-out", data=data, phase_gate=True, seeds=[10001])
    assert first.provenance.prior_exposures == 0
    (entry,) = read_exposures("held-out", data)
    assert entry.dataset_identity == first.provenance.dataset_identity
    assert entry.commit == "abc"
    # The history now records this data: a sealed manifest no longer matches it.
    with pytest.raises(ManifestError, match="manifest is sealed"):
        evaluate("held-out", data=data, phase_gate=True, seeds=[10001])
    mark_exposed("held-out", data)
    again = evaluate("held-out", data=data, phase_gate=True, seeds=[10001])
    assert again.provenance.prior_exposures == 1  # post-exposure
    assert again.provenance.dataset_identity == first.provenance.dataset_identity
    assert len(read_exposures("held-out", data)) == 2


def test_exposed_status_needs_a_recorded_exposure(data):
    _build(data)
    seal_manifest("held-out", data)
    with pytest.raises(ManifestError, match="nothing to acknowledge"):
        mark_exposed("held-out", data)


def test_no_held_out_data_is_present_in_the_repository():
    assert not (DATA / "manifests" / "held-out.yaml").exists()
    assert not (DATA / "held-out").exists()
    assert not exposure_path("held-out").exists()
