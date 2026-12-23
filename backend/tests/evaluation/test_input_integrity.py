"""Input integrity: semantic validation of manifests, label files, seeds and results.

Hash checks prove files are the recorded ones; they say nothing about whether the files make
sense. Each test below rewrites the manifest with **correctly recomputed hashes**
(``_rewrite``), checks those hashes independently (``_assert_hashes_valid``), and then expects
a semantic refusal. The error messages never mention a hash.
"""

import json
import shutil

import pytest
import yaml
from argos_evaluation import cli
from argos_evaluation import manifest as manifest_module
from argos_evaluation.evaluate import evaluate
from argos_evaluation.harness import check_observed_actors
from argos_evaluation.manifest import (
    DATA,
    ManifestError,
    SpecRef,
    VariantLabels,
    check_actor_inventory,
    listing_hash,
    load_manifest,
    load_variants,
    refresh_manifest,
    sha256_bytes,
    spec_bytes,
)
from argos_evaluation.metrics import LabelError
from argos_evaluation.observe import EventLabel
from argos_evaluation.schema import EvaluationResult
from argos_ingestion.scenario import load_scenario, parse_scenario
from argos_ingestion.simulator import Simulator, actor_inventory
from pydantic import ValidationError

MANIFEST = "manifests/development.yaml"
BRUTE = "development/brute_force_c2.labels.yaml"
TYPO = "development/admin_typo_lookalike.labels.yaml"


@pytest.fixture
def data(tmp_path):
    target = tmp_path / "data"
    shutil.copytree(DATA, target)
    return target


def _rewrite(data, *, seeds=None, variants=None):
    """Write the manifest with every hash recomputed, bypassing semantic validation."""
    path = data / MANIFEST
    raw = yaml.safe_load(path.read_text())
    if seeds is not None:
        raw["seeds"] = seeds
    if variants is not None:
        raw["variants"] = variants
    for entry in raw["variants"]:
        entry["labels_sha256"] = sha256_bytes((data / entry["labels"]).read_bytes())
        entry["spec_sha256"] = sha256_bytes(spec_bytes(SpecRef(**entry["spec"]), data))
    raw["manifest_sha256"] = listing_hash(raw)
    path.write_text(yaml.safe_dump(raw, sort_keys=False))
    _assert_hashes_valid(data)


def _assert_hashes_valid(data):
    raw = yaml.safe_load((data / MANIFEST).read_text())
    assert listing_hash(raw) == raw["manifest_sha256"]
    for entry in raw["variants"]:
        assert sha256_bytes((data / entry["labels"]).read_bytes()) == entry["labels_sha256"]
        assert sha256_bytes(spec_bytes(SpecRef(**entry["spec"]), data)) == entry["spec_sha256"]


def _edit_labels(data, relative, change):
    path = data / relative
    raw = yaml.safe_load(path.read_text())
    change(raw)
    path.write_text(yaml.safe_dump(raw, sort_keys=False))


def _entry(labels, bundled):
    return {"labels": labels, "spec": {"bundled": bundled}}


def _refused(data, match):
    """Semantic refusal, from the listing or from the variants, never a hash mismatch."""
    with pytest.raises(ManifestError, match=match) as caught:
        load_variants(load_manifest("development", data), data)
    assert "hash" not in str(caught.value)


def test_rewritten_valid_manifest_loads(data):
    original = [labels.variant_id for _, labels, _ in load_variants(load_manifest("development"))]
    _rewrite(data)
    found = load_variants(load_manifest("development", data), data)
    assert [labels.variant_id for _, labels, _ in found] == original
    assert original[:3] == ["brute_force_c2", "admin_typo_lookalike", "background_only"]


# --- seeds and evaluation units ---------------------------------------------------------------


def test_reversed_seed_range_is_refused(data):
    _rewrite(data, seeds={"first": 20, "last": 1})
    _refused(data, "reversed")


@pytest.mark.parametrize("bad", [{"first": "1", "last": 20}, {"first": True, "last": 20}])
def test_non_integer_seeds_are_refused(data, bad):
    _rewrite(data, seeds=bad)
    _refused(data, "seeds.first")


def test_negative_seed_is_refused(data):
    _rewrite(data, seeds={"first": -1, "last": 3})
    _refused(data, "seeds.first")


@pytest.mark.parametrize(
    ("seeds", "match"),
    [([1, 1], "more than once"), ([], "no seeds"), ([-2], "non-negative"), ([True], "integers")],
)
def test_chosen_seeds_must_be_distinct_units(seeds, match):
    with pytest.raises(ManifestError, match=match):
        evaluate("development", seeds=seeds)


@pytest.mark.parametrize("text", ["3-1", "-1", "a-b"])
def test_cli_rejects_invalid_seed_ranges(text, capsys):
    with pytest.raises(SystemExit) as caught:
        cli.main(["eval", "--split", "development", "--seeds", text])
    assert caught.value.code == 2
    assert "seeds must look like 1-20" in capsys.readouterr().err


def test_empty_variant_list_is_refused(data):
    _rewrite(data, variants=[])
    _refused(data, "variants")


def test_duplicate_label_entry_is_refused(data):
    _rewrite(data, variants=[_entry(BRUTE, "brute_force_c2"), _entry(BRUTE, "background_only")])
    _refused(data, "label file is listed more than once")


def test_duplicate_scenario_entry_is_refused(data):
    shutil.copy(data / BRUTE, data / "development/copy.labels.yaml")
    _edit_labels(data, "development/copy.labels.yaml", lambda r: r.update(variant_id="copy"))
    _rewrite(
        data,
        variants=[
            _entry(BRUTE, "brute_force_c2"),
            _entry("development/copy.labels.yaml", "brute_force_c2"),
        ],
    )
    _refused(data, "scenario spec is listed more than once")


def test_duplicate_variant_id_is_refused(data):
    _edit_labels(data, TYPO, lambda r: r.update(variant_id="brute_force_c2"))
    _rewrite(data)
    _refused(data, "variant ID brute_force_c2 is used more than once")


def test_malformed_variant_id_is_refused(data):
    _edit_labels(data, TYPO, lambda r: r.update(variant_id="Has Spaces"))
    _rewrite(data)
    _refused(data, "variant_id")


# --- splits -----------------------------------------------------------------------------------


def test_label_split_must_match_manifest_split(data):
    _edit_labels(data, BRUTE, lambda r: r.update(split="held-out"))
    _rewrite(data)
    _refused(data, "says split held-out; the manifest is development")


# --- actor inventory --------------------------------------------------------------------------


def test_missing_scripted_actor_is_refused(data):
    _edit_labels(data, BRUTE, lambda r: r.update(actors={}))
    _rewrite(data)
    _refused(data, r"missing from the label file: \['actor-0'\]")


def test_nonexistent_actor_is_refused(data):
    _edit_labels(data, BRUTE, lambda r: r["actors"].update({"actor-1": {"malicious": True}}))
    _rewrite(data)
    _refused(data, r"not in the scenario: \['actor-1'\]")


def test_background_only_label_cannot_invent_actors(data):
    path = "development/background_only.labels.yaml"
    _edit_labels(data, path, lambda r: r.update(actors={"actor-0": {"malicious": False}}))
    _rewrite(data)
    _refused(data, r"not in the scenario: \['actor-0'\]")


def test_reserved_background_identity_is_refused(data):
    _edit_labels(
        data, BRUTE, lambda r: r["actors"].update({"bg-login-admin": {"malicious": False}})
    )
    _rewrite(data)
    _refused(data, r"reserved for background actors: \['bg-login-admin'\]")


def test_maliciousness_must_match_the_scenario(data):
    # Before semantic validation this edit was caught only by the label hash
    # (test_tampered_label_file_is_refused). With recomputed hashes it is still refused.
    _edit_labels(data, BRUTE, lambda r: r["actors"]["actor-0"].update(malicious=False))
    _rewrite(data)
    _refused(data, r"maliciousness disagrees with the scenario for \['actor-0'\]")


def test_lookalike_cannot_be_labelled_malicious(data):
    _edit_labels(data, TYPO, lambda r: r["actors"]["actor-0"].update(malicious=True))
    _rewrite(data)
    _refused(data, "maliciousness disagrees")


def test_duplicated_actor_key_in_label_file_is_refused(data):
    path = data / BRUTE
    text = path.read_text()
    path.write_text(text + "  actor-0: {malicious: false}\n")
    _rewrite(data)
    _refused(data, "duplicate key 'actor-0'")


def test_duplicated_key_in_manifest_is_refused(data):
    _rewrite(data)
    path = data / MANIFEST
    path.write_text(path.read_text() + "status: sealed\n")
    with pytest.raises(ManifestError, match="duplicate key 'status'"):
        load_manifest("development", data)


def test_scenario_with_repeated_identities_is_refused():
    spec = load_scenario("brute_force_c2")
    repeated = spec.model_copy(update={"users": (spec.users[0], *spec.users)})
    labels = VariantLabels(
        variant_id="x", family="x", split="development", actors={"actor-0": {"malicious": True}}
    )
    check_actor_inventory(spec, labels)  # the bundled spec is fine
    with pytest.raises(ManifestError, match=r"repeats actor identities: \['bg-login-admin'\]"):
        check_actor_inventory(repeated, labels)


@pytest.mark.parametrize(
    "scenario_id", ["brute_force_c2", "admin_typo_lookalike", "background_only"]
)
def test_inventory_is_exactly_the_simulated_actors(scenario_id):
    spec = load_scenario(scenario_id)
    simulator = Simulator(spec, seed=1)
    simulator.run_script()
    observed = {label.actor for label in simulator.labels.values()}
    inventory = {actor.name: actor.malicious for actor in actor_inventory(spec)}
    assert observed == set(inventory)  # every defined actor emits in these specs
    for label in simulator.labels.values():
        assert label.malicious == inventory[label.actor]


def test_events_from_undefined_actors_are_refused():
    labels = {"e1": EventLabel(actor="actor-0", malicious=True, phase="credential_access")}
    check_observed_actors(labels, frozenset({"actor-0", "bg-login-admin"}))
    with pytest.raises(LabelError, match=r"does not define: \['actor-0'\]"):
        check_observed_actors(labels, frozenset({"bg-login-admin"}))


# --- result reconciliation --------------------------------------------------------------------


@pytest.fixture(scope="module")
def result_json():
    return evaluate("development", seeds=[1, 2]).model_dump(mode="json")


def test_generated_result_reconciles(result_json):
    EvaluationResult.model_validate(result_json)
    assert (
        result_json["variant_family"].items()
        >= {
            "admin_typo_lookalike": "admin_typo",
            "background_only": "background_only",
            "brute_force_c2": "credential_brute_force",
        }.items()
    )
    assert len(result_json["variant_family"]) == len(load_manifest("development").variants)


def _tampered(result_json, change):
    data = json.loads(json.dumps(result_json))
    change(data)
    return data


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (
            lambda d: d["per_variant"]["brute_force_c2"]["sample_sizes"].update(runs=3),
            "one per seed",
        ),
        (lambda d: d["overall"]["sample_sizes"].update(runs=7), "overall runs"),
        (
            lambda d: d["per_family"]["admin_typo"]["sample_sizes"].update(events=1),
            "family admin_typo events",
        ),
        (lambda d: d["overall"]["sample_sizes"].update(detections=0), "overall detections"),
        (lambda d: d["overall"]["sample_sizes"].update(variants=4), "overall counts 4 variants"),
        (lambda d: d["variant_family"].pop("background_only"), "variant-family map"),
        (lambda d: d["variant_family"].update(background_only="no_family"), "variant-family map"),
        (lambda d: d["variant_family"].update(background_only="admin_typo"), "counts 3 variants"),
        (lambda d: d["per_family"].pop("admin_typo"), "variant-family map"),
        (lambda d: d["provenance"].update(seeds=[1, 1]), "distinct"),
    ],
)
def test_unreconciled_results_are_refused(result_json, change, match):
    with pytest.raises(ValidationError, match=match):
        EvaluationResult.model_validate(_tampered(result_json, change))


def test_compare_reports_an_inconsistent_result(tmp_path, result_json, capsys):
    good, bad = tmp_path / "good.json", tmp_path / "bad.json"
    good.write_text(json.dumps(result_json))
    tampered = _tampered(result_json, lambda d: d["overall"]["sample_sizes"].update(runs=99))
    bad.write_text(json.dumps(tampered))
    assert cli.main(["compare", str(good), str(bad)]) == 1
    assert "bad.json is not a valid, internally consistent result" in capsys.readouterr().out


# --- ambiguous scenario specs (repeated YAML keys) --------------------------------------------

DELAYED = "development/dev-dly-01.yaml"
REPEATS = {
    "top level": ("duration_minutes: 180\n", "duration_minutes: 180\nduration_minutes: 30\n"),
    "delivery": (
        "delivery: {delay_probability: 0.3, max_delay_seconds: 120}",
        "delivery: {delay_probability: 0.3, max_delay_seconds: 120, delay_probability: 0.0}",
    ),
    "actor": ("    c2_port: 4444\n", "    c2_port: 4444\n    c2_ip: 10.0.0.99\n"),
}


def _repeat_key(data, where):
    path = data / DELAYED
    old, new = REPEATS[where]
    text = path.read_text()
    assert text.count(old) == 1
    path.write_text(text.replace(old, new))


@pytest.mark.parametrize("where", sorted(REPEATS))
def test_rehashed_file_spec_with_a_repeated_key_is_refused(data, where):
    _repeat_key(data, where)
    _rewrite(data)  # the ambiguous spec's hash is recorded correctly
    _refused(data, "duplicate key")


@pytest.mark.parametrize("where", sorted(REPEATS))
def test_refresh_refuses_to_hash_an_ambiguous_spec(data, where):
    _repeat_key(data, where)
    with pytest.raises(ManifestError, match="duplicate key"):
        refresh_manifest("development", data)


def test_rehashed_bundled_spec_with_a_repeated_key_is_refused(data, monkeypatch):
    original = manifest_module.bundled_spec_text

    def ambiguous(scenario_id):
        text = original(scenario_id)
        if scenario_id != "brute_force_c2":
            return text
        assert text.count(b"\nduration_minutes:") == 1
        return text.replace(b"\nduration_minutes:", b"\nduration_minutes: 30\nduration_minutes:")

    monkeypatch.setattr(manifest_module, "bundled_spec_text", ambiguous)
    _rewrite(data)
    _refused(data, "brute_force_c2: duplicate key 'duration_minutes'")


def test_ambiguous_spec_is_refused_before_any_simulation(data, monkeypatch):
    _repeat_key(data, "actor")
    _rewrite(data)

    def never(*_args, **_kwargs):
        raise AssertionError("a run started before the spec was validated")

    monkeypatch.setattr("argos_evaluation.evaluate.observe", never)
    with pytest.raises(ManifestError, match="duplicate key 'c2_ip'"):
        evaluate("development", data=data)


def test_production_scenario_parsing_is_unchanged():
    """The strict check belongs to evaluation only: production parsing keeps PyYAML's
    behaviour (the last of two equal keys wins), and bundled scenarios load as before."""
    text = (DATA / DELAYED).read_text()
    old, new = REPEATS["actor"]
    assert parse_scenario(text.replace(old, new)).actors[0].model_dump()["c2_ip"] == "10.0.0.99"
    assert load_scenario("brute_force_c2").scenario_id == "brute_force_c2"
