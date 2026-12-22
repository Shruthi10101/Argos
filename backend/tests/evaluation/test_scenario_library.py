"""The development scenario library (docs/EVALUATION.md §3.1, §3.2, §5.1, §6)."""

from collections import Counter
from datetime import timedelta
from importlib import resources
from pathlib import Path

import pytest
import yaml
from argos_api.platform import Platform
from argos_evaluation.harness import GENERATION, Variant, variants
from argos_evaluation.manifest import (
    DATA,
    ManifestError,
    SpecRef,
    VariantEntry,
    VariantLabels,
    load_manifest,
    load_spec,
)
from argos_ingestion.scenario import (
    list_scenarios,
    load_scenario,
    load_scenario_file,
    parse_scenario,
)
from argos_ingestion.simulator import (
    MALICIOUS_BY_TYPE,
    Outcome,
    OutcomeReason,
    Simulator,
    actor_inventory,
)
from fastapi.testclient import TestClient
from pydantic import ValidationError

BUNDLED = ["admin_typo_lookalike", "background_only", "brute_force_c2"]
FAMILIES = {
    # §3.1 families
    "credential_brute_force",
    "c2_beaconing",
    "insider_exfiltration",
    "admin_typo",
    "software_updater",
    "payroll_export",
    "background_only",
    # added in Step 2.2: benign failures, mixed runs, delayed delivery
    "benign_auth_failure",
    "mixed_activity",
    "delayed_delivery",
}


@pytest.fixture(scope="module")
def library() -> dict[str, Variant]:
    return {v.variant_id: v for v in variants(load_manifest("development"))}


def _variant_ids() -> list[str]:
    return sorted(v.variant_id for v in variants(load_manifest("development")))


def _stream(spec, seed):
    simulator = Simulator(spec, seed=seed)
    events = simulator.run_script()
    return [e.model_dump_json() for e in events], dict(simulator.labels)


# --- manifest and files -----------------------------------------------------------------------


def test_every_family_has_at_least_three_variants(library):
    per_family = Counter(v.family for v in library.values())
    assert set(per_family) == FAMILIES
    assert min(per_family.values()) >= 3, per_family


def test_bundled_scenarios_remain_in_the_library(library):
    assert sorted(v.scenario_id for v in library.values() if v.scenario_id in BUNDLED) == BUNDLED


def test_development_files_are_exactly_those_the_manifest_lists():
    manifest = load_manifest("development")
    listed = {e.labels for e in manifest.variants} | {
        e.spec.path for e in manifest.variants if e.spec.path
    }
    on_disk = {str(p.relative_to(DATA)) for p in (DATA / "development").glob("*.yaml")}
    assert on_disk == listed  # no orphaned or unlisted spec or label file


def test_file_specs_are_named_by_their_variant_and_never_bundled(library):
    bundled_dir = Path(str(resources.files("argos_ingestion.scenarios")))
    for variant in library.values():
        if variant.scenario_id in BUNDLED:
            continue
        assert variant.spec.scenario_id == variant.variant_id
        assert not (bundled_dir / f"{variant.variant_id}.yaml").exists()


def test_api_lists_only_bundled_scenarios():
    from main import app

    assert list_scenarios() == BUNDLED
    listed = sorted(s["scenario_id"] for s in TestClient(app).get("/api/scenarios").json())
    assert listed == BUNDLED


def test_variants_differ_in_more_than_seed(library):
    """§3.2: variants of a family differ in parameters, entities or background, not only seed."""
    normalised: Counter[str] = Counter()
    for variant in library.values():
        body = variant.spec.model_dump(mode="json", exclude={"scenario_id", "title", "description"})
        body.pop("default_seed")
        normalised[repr(sorted(body.items()))] += 1
    assert max(normalised.values()) == 1


# --- spec references --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        {},
        {"bundled": "brute_force_c2", "path": "development/x.yaml"},
        {"path": "/etc/x.yaml"},
        {"path": "development/../../x.yaml"},
    ],
)
def test_spec_reference_names_exactly_one_contained_source(raw):
    with pytest.raises(ValidationError):
        SpecRef.model_validate(raw)


def _labels(variant_id):
    return VariantLabels(variant_id=variant_id, family="f", split="development")


def test_file_spec_must_carry_its_variant_id(tmp_path):
    (tmp_path / "s.yaml").write_text(
        (DATA / "development/dev-bg-03.yaml").read_text().replace("dev-bg-03", "dev-other")
    )
    entry = VariantEntry(labels="x", labels_sha256="", spec=SpecRef(path="s.yaml"), spec_sha256="")
    with pytest.raises(ManifestError, match="scenario_id must equal the variant ID"):
        load_spec(entry, _labels("dev-bg-03"), tmp_path)
    assert load_spec(entry, _labels("dev-other"), tmp_path).scenario_id == "dev-other"


def test_file_spec_cannot_shadow_a_bundled_scenario(tmp_path):
    text = (resources.files("argos_ingestion.scenarios") / "background_only.yaml").read_text()
    (tmp_path / "s.yaml").write_text(text)
    entry = VariantEntry(labels="x", labels_sha256="", spec=SpecRef(path="s.yaml"), spec_sha256="")
    with pytest.raises(ManifestError, match="reuses bundled scenario ID"):
        load_spec(entry, _labels("background_only"), tmp_path)


def test_invalid_file_spec_is_a_manifest_error(tmp_path):
    (tmp_path / "s.yaml").write_text("scenario_id: dev-x\n")
    entry = VariantEntry(labels="x", labels_sha256="", spec=SpecRef(path="s.yaml"), spec_sha256="")
    with pytest.raises(ManifestError, match="s.yaml is invalid"):
        load_spec(entry, _labels("dev-x"), tmp_path)


# --- scenario specs ---------------------------------------------------------------------------


def _spec_text(**changes):
    raw = yaml.safe_load((DATA / "development/dev-mix-01.yaml").read_text())
    raw.update(changes)
    return yaml.safe_dump(raw)


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda r: r["hosts"].append(dict(r["hosts"][0])), "hostname is defined more than once"),
        (lambda r: r["users"].append(dict(r["users"][0])), "user name is defined more than once"),
        (lambda r: r["users"][0]["hosts"].append("nowhere"), "names an undefined host"),
        (lambda r: r["actors"][0].update(target_host="nowhere"), "undefined host nowhere"),
        (lambda r: r["actors"][1].update(user="mallory"), "undefined user mallory"),
        (lambda r: r["actors"][2].update(host="nowhere"), "undefined host nowhere"),
    ],
)
def test_specs_with_unresolved_references_are_refused(mutate, match):
    raw = yaml.safe_load((DATA / "development/dev-mix-01.yaml").read_text())
    mutate(raw)
    with pytest.raises(ValidationError, match=match):
        parse_scenario(yaml.safe_dump(raw))


def test_bundled_spec_loaded_by_path_runs_identically_to_loading_by_id():
    """§6: the file loader does not change how a spec is simulated."""
    folder = Path(str(resources.files("argos_ingestion.scenarios")))
    for scenario_id in BUNDLED:
        by_id = Platform(generation_ids=lambda: GENERATION)
        by_id.run_scenario(scenario_id, 5)
        by_path = Platform(generation_ids=lambda: GENERATION)
        by_path.run_spec(load_scenario_file(folder / f"{scenario_id}.yaml"), 5)
        for platform in (by_id, by_path):
            assert platform.simulator is not None
        assert [e.model_dump_json() for e in by_id.events.all()] == [
            e.model_dump_json() for e in by_path.events.all()
        ]
        for name in ("detections", "incidents", "verdicts"):
            assert repr(getattr(by_id.investigator, name)) == repr(
                getattr(by_path.investigator, name)
            )


# --- reproducibility and inventories ----------------------------------------------------------


@pytest.mark.parametrize("variant_id", _variant_ids())
def test_variant_runs_are_reproducible(library, variant_id):
    spec = library[variant_id].spec
    assert _stream(spec, 4) == _stream(spec, 4)
    assert _stream(spec, 4)[0] != _stream(spec, 5)[0]


@pytest.mark.parametrize("variant_id", _variant_ids())
def test_every_scripted_actor_acts_and_nothing_else_appears(library, variant_id):
    variant = library[variant_id]
    _, labels = _stream(variant.spec, 2)
    observed = Counter(label.actor for label in labels.values())
    inventory = {a.name: a for a in actor_inventory(variant.spec)}
    assert set(observed) <= set(inventory)
    scripted = {name for name, a in inventory.items() if a.scripted}
    assert scripted == set(variant.actors)
    assert scripted <= set(observed), "every scripted actor emits at least one event"
    for label in labels.values():
        assert label.malicious == inventory[label.actor].malicious


def test_actor_types_have_fixed_maliciousness():
    assert MALICIOUS_BY_TYPE == {
        "brute_force_c2": True,
        "admin_typo": False,
        "c2_beacon": True,
        "insider_exfil": True,
        "software_updater": False,
        "payroll_export": False,
        "service_retry": False,
    }


@pytest.mark.parametrize(
    ("variant_id", "actor", "phases", "kinds"),
    [
        ("dev-c2b-01", "actor-0", {"command_and_control"}, {"network_activity"}),
        (
            "dev-ins-01",
            "actor-0",
            {"collection", "exfiltration"},
            {"authentication", "file_activity", "device_activity"},
        ),
        ("dev-upd-01", "actor-0", {"update_check"}, {"network_activity"}),
        ("dev-pay-02", "actor-0", {"payroll_export"}, {"authentication", "file_activity"}),
        ("dev-svc-01", "actor-0", {"service_retry"}, {"authentication"}),
    ],
)
def test_new_actor_types_emit_their_behaviour(library, variant_id, actor, phases, kinds):
    simulator = Simulator(library[variant_id].spec, seed=1)
    events = simulator.run_script()
    mine = [e for e in events if simulator.labels[e.event_id].actor == actor]
    assert {simulator.labels[e.event_id].phase for e in mine} == phases
    assert {e.class_name.value for e in mine} == kinds


def test_service_retry_without_success_only_fails(library):
    simulator = Simulator(library["dev-svc-02"].spec, seed=1)
    events = simulator.run_script()
    mine = [e for e in events if simulator.labels[e.event_id].actor == "actor-0"]
    assert len(mine) == 30
    assert {simulator.labels[e.event_id].outcome for e in mine} == {Outcome.FAILURE}


# --- delayed and out-of-order delivery --------------------------------------------------------


@pytest.mark.parametrize("variant_id", ["dev-dly-01", "dev-dly-02", "dev-dly-03"])
def test_delayed_delivery_reorders_without_changing_events(library, variant_id):
    spec = library[variant_id].spec
    undelayed = spec.model_copy(update={"delivery": None})
    delayed_events = Simulator(spec, seed=3).run_script()
    plain_simulator = Simulator(undelayed, seed=3)
    plain_events = plain_simulator.run_script()
    assert sorted(e.model_dump_json() for e in delayed_events) == sorted(
        e.model_dump_json() for e in plain_events
    )
    times = [e.time for e in delayed_events]
    assert times != sorted(times), "some events arrive after later ones"
    assert [e.time for e in plain_events] == sorted(e.time for e in plain_events)
    assert spec.delivery is not None
    limit = timedelta(seconds=spec.delivery.max_delay_seconds)
    position = {e.event_id: i for i, e in enumerate(delayed_events)}
    for earlier, later in zip(plain_events, plain_events[1:], strict=False):
        if later.time - earlier.time > limit:  # beyond any delay, order is kept
            assert position[earlier.event_id] < position[later.event_id]


def test_specs_without_delivery_are_unchanged_by_the_delivery_feature():
    spec = load_scenario("brute_force_c2")
    events = Simulator(spec, seed=7).run_script()
    assert [e.time for e in events] == sorted(e.time for e in events)


# --- outcome labels and attributable prevention controls --------------------------------------


def test_outcomes_name_their_reason_and_preventing_control():
    spec = load_scenario("brute_force_c2")
    simulator = Simulator(spec, seed=7)
    before = simulator.run_until(spec.start + timedelta(minutes=90))
    labels = simulator.labels
    failures = [e for e in before if labels[e.event_id].outcome is Outcome.FAILURE]
    assert failures
    for event in failures:
        assert labels[event.event_id].outcome_reason is OutcomeReason.INVALID_PASSWORD
        assert labels[event.event_id].prevented_by is None  # no control caused a bad password
    successes = [
        labels[e.event_id] for e in before if labels[e.event_id].outcome is Outcome.SUCCESS
    ]
    assert all(lab.outcome_reason is None and lab.prevented_by is None for lab in successes)

    simulator.apply_action("block_ip", "91.234.33.20")  # the C2 server
    simulator.apply_action("block_ip", "185.220.101.45")  # the brute-force source
    simulator.apply_action("disable_account", "alice")
    after = simulator.run_until(spec.start + timedelta(minutes=180))
    blocked_c2 = [labels[e.event_id] for e in after if labels[e.event_id].actor == "actor-0"]
    assert blocked_c2 and all(
        lab.outcome is Outcome.BLOCKED
        and lab.outcome_reason is OutcomeReason.DESTINATION_BLOCKED
        and lab.prevented_by == ("block_ip", "91.234.33.20")
        for lab in blocked_c2
    )
    disabled = [labels[e.event_id] for e in after if labels[e.event_id].actor == "bg-login-alice"]
    assert disabled and all(
        lab.outcome is Outcome.FAILURE
        and lab.outcome_reason is OutcomeReason.ACCOUNT_DISABLED
        and lab.prevented_by == ("disable_account", "alice")
        for lab in disabled
    )


def test_blocked_login_source_is_attributed_to_the_source_block():
    spec = load_scenario("brute_force_c2")
    simulator = Simulator(spec, seed=7)
    simulator.apply_action("block_ip", "185.220.101.45")
    events = simulator.run_until(spec.start + timedelta(minutes=70))
    attacker = [
        simulator.labels[e.event_id]
        for e in events
        if simulator.labels[e.event_id].actor == "actor-0"
    ]
    assert attacker and all(
        lab.outcome is Outcome.BLOCKED
        and lab.outcome_reason is OutcomeReason.SOURCE_BLOCKED
        and lab.prevented_by == ("block_ip", "185.220.101.45")
        for lab in attacker
    )


def test_insider_is_stopped_by_disabling_the_account(library):
    spec = library["dev-ins-01"].spec
    simulator = Simulator(spec, seed=1)
    simulator.apply_action("disable_account", "bob")
    events = simulator.run_script()
    insider = [
        simulator.labels[e.event_id]
        for e in events
        if simulator.labels[e.event_id].actor == "actor-0"
    ]
    assert insider and all(
        lab.outcome_reason is OutcomeReason.ACCOUNT_DISABLED
        and lab.prevented_by == ("disable_account", "bob")
        for lab in insider
    )


def test_events_carry_no_label_fields():
    """Outcome reasons and controls stay in the label map, never in observable telemetry."""
    spec = load_scenario("brute_force_c2")
    simulator = Simulator(spec, seed=7)
    simulator.apply_action("block_ip", "91.234.33.20")
    for event in simulator.run_script():
        text = event.model_dump_json()
        for marker in ("outcome_reason", "prevented_by", "malicious", "actor-0", "phase"):
            assert marker not in text
