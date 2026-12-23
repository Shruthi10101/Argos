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
from argos_evaluation.cli import main
from argos_evaluation.evaluate import evaluate, measure
from argos_evaluation.heldout import (
    check_gate_ready,
    check_split_integrity,
    dataset_identity,
    exposure_path,
    mark_exposed,
    normalised_structure,
    read_exposures,
    record_exposure,
    result_digest,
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
            "held-out",
            f"id{k}",
            on=date(2026, 12, 22),
            commit="c",
            command=["x"],
            result_sha256="r" * 64,
            data=data,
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


FROZEN = "0123456789abcdef0123456789abcdef01234567"


def _gate(manifest, data, **overrides):
    arguments = {
        "phase_gate": True,
        "dirty_paths": (),
        "seeds": None,
        "frozen_revision": FROZEN,
        "commit": FROZEN,
        "data": data,
    }
    return check_gate_ready(manifest, **(arguments | overrides))


def test_gate_conditions(data):
    _build(data)
    opened = load_manifest("held-out", data)
    with pytest.raises(ManifestError, match="phase gate"):
        _gate(opened, data, phase_gate=False)
    with pytest.raises(ManifestError, match="must be sealed"):
        _gate(opened, data)
    sealed = seal_manifest("held-out", data)
    assert _gate(sealed, data) == 0
    for dirty in (
        "backend/evaluation/data/manifests/held-out.yaml",
        "backend/evaluation/data/held-out/",
    ):
        with pytest.raises(ManifestError, match="uncommitted or modified"):
            _gate(sealed, data, dirty_paths=(dirty,))


def test_a_gate_run_uses_exactly_the_sealed_seed_set(data):
    _build(data, seeds=(10001, 10003))
    sealed = seal_manifest("held-out", data)
    assert _gate(sealed, data, seeds=None) == 0
    assert _gate(sealed, data, seeds=[10003, 10001, 10002]) == 0  # the same set, any order
    for override in ([10001], [10001, 10002], [10001, 10002, 10003, 10004], [1, 2, 3]):
        with pytest.raises(ManifestError, match="exactly the sealed seed set"):
            _gate(sealed, data, seeds=override)
    # Nor can a caller hand in an altered manifest object in place of the committed one.
    altered = sealed.model_copy(update={"seeds": sealed.seeds.model_copy(update={"last": 10001})})
    with pytest.raises(ManifestError, match="committed sealed manifest"):
        _gate(altered, data)


def test_a_gate_run_needs_the_frozen_revision_checked_out_and_clean(data):
    _build(data)
    sealed = seal_manifest("held-out", data)
    with pytest.raises(ManifestError, match="--frozen-revision"):
        _gate(sealed, data, frozen_revision=None)
    for malformed in ("0123456", FROZEN.upper(), FROZEN + "0", "HEAD", "main"):
        with pytest.raises(ManifestError, match="full 40-character"):
            _gate(sealed, data, frozen_revision=malformed)
    with pytest.raises(ManifestError, match="not the frozen revision"):
        _gate(sealed, data, commit="f" * 40)
    with pytest.raises(ManifestError, match="not the frozen revision"):
        _gate(sealed, data, commit="unknown")  # no git: never treated as frozen
    with pytest.raises(ManifestError, match="working tree differs"):
        _gate(sealed, data, dirty_paths=("backend/services/detection/src/x.py",))


def test_gate_run_records_exposure_and_requires_acknowledgement(data, monkeypatch):
    monkeypatch.setattr(provenance, "git_state", lambda: (FROZEN, False, ()))
    _build(data)
    with pytest.raises(ManifestError, match="must be sealed"):
        evaluate("held-out", data=data, phase_gate=True, frozen_revision=FROZEN)
    seal_manifest("held-out", data)
    with pytest.raises(ManifestError, match="phase gate"):
        evaluate("held-out", data=data, frozen_revision=FROZEN)
    with pytest.raises(ManifestError, match="exactly the sealed seed set"):
        evaluate("held-out", data=data, seeds=[10001], phase_gate=True, frozen_revision=FROZEN)
    with pytest.raises(ManifestError, match="--frozen-revision"):
        evaluate("held-out", data=data, phase_gate=True)
    assert read_exposures("held-out", data) == []  # every refusal came before any run
    first = evaluate("held-out", data=data, phase_gate=True, frozen_revision=FROZEN)
    assert first.provenance.prior_exposures == 0
    (entry,) = read_exposures("held-out", data)
    assert entry.dataset_identity == first.provenance.dataset_identity
    assert entry.commit == FROZEN
    assert first.provenance.seeds == (10001, 10002)  # the whole sealed set
    assert entry.result_sha256 == result_digest(first)  # the exposure names what it produced
    # The history now records this data: a sealed manifest no longer matches it.
    with pytest.raises(ManifestError, match="manifest is sealed"):
        evaluate("held-out", data=data, phase_gate=True, frozen_revision=FROZEN)
    mark_exposed("held-out", data)
    again = evaluate("held-out", data=data, phase_gate=True, frozen_revision=FROZEN)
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


def test_timings_never_run_on_held_out_data(capsys):
    with pytest.raises(ManifestError, match="never run on held-out"):
        measure("held-out", seeds=None, repetitions=1)
    code = main(["eval", "--split", "held-out", "--phase-gate", "--timings", "1"])
    assert code == 2
    assert "never run on held-out" in capsys.readouterr().err
