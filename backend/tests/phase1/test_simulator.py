import pytest
from argos_core.events import canonical_json, stream_digest
from argos_ingestion.scenario import list_scenarios, load_scenario
from argos_ingestion.simulator import SimulationActionError, Simulator

SCENARIOS = ["admin_typo_lookalike", "background_only", "brute_force_c2"]
# Seed-7 stream digests. Identical on Python 3.12 and 3.13 and independent of PYTHONHASHSEED.
# A change here means the simulated data changed: update deliberately and say so in the PR.
GOLDEN_SEED_7 = {
    "admin_typo_lookalike": "ee2693aa9a9e6b0f8471767cf5c70b7cffe0a3024f53d1fd13ce7357e2e23e7c",
    "background_only": "bed172d94fceb9fc2f16507efef17822d9abd2f749734b286c78d9a8d816f2af",
    "brute_force_c2": "89fb9d68cd0684581f5d408deeee1d452c8264723f70e7eed1514d5da0b6fe49",
}


def test_bundled_scenarios():
    assert list_scenarios() == SCENARIOS


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_same_seed_gives_identical_event_stream(scenario):
    spec = load_scenario(scenario)
    first = Simulator(spec, seed=7).run_script()
    second = Simulator(spec, seed=7).run_script()

    assert stream_digest(first) == stream_digest(second)
    assert [e.event_id for e in first] == [e.event_id for e in second]


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_seed_7_stream_matches_golden_digest(scenario):
    events = Simulator(load_scenario(scenario), seed=7).run_script()
    assert stream_digest(events) == GOLDEN_SEED_7[scenario]


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_different_seed_gives_different_stream(scenario):
    spec = load_scenario(scenario)
    assert stream_digest(Simulator(spec, seed=7).run_script()) != stream_digest(
        Simulator(spec, seed=8).run_script()
    )


def test_events_are_in_time_order_and_unique():
    events = Simulator(load_scenario("brute_force_c2")).run_script()
    assert [e.time for e in events] == sorted(e.time for e in events)
    assert len({e.event_id for e in events}) == len(events)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_ground_truth_is_kept_out_of_events(scenario):
    sim = Simulator(load_scenario(scenario))
    events = sim.run_script()

    assert set(sim.labels) == {e.event_id for e in events}
    serialized = "\n".join(canonical_json(e) for e in events).lower()
    for marker in ("malicious", "actor-", "bg-login", "bg-net", "brute", "phase", scenario):
        assert marker not in serialized
    assert all(e.metadata.position.startswith(sim.run_id) for e in events)


def test_labels_mark_only_the_attacker_malicious():
    sim = Simulator(load_scenario("brute_force_c2"))
    events = sim.run_script()
    malicious = [e for e in events if sim.labels[e.event_id].malicious]

    assert malicious
    assert {sim.labels[e.event_id].actor for e in malicious} == {"actor-0"}
    lookalike = Simulator(load_scenario("admin_typo_lookalike"))
    lookalike.run_script()
    assert not any(label.malicious for label in lookalike.labels.values())


def test_response_actions_change_later_events():
    sim = Simulator(load_scenario("brute_force_c2"))
    sim.run_script()
    sim.apply_action("block_ip", "91.234.33.20")
    later = sim.run_until(sim.now + (sim.end_of_script - sim.spec.start) / 6)
    to_c2 = [e for e in later if e.dst_endpoint and e.dst_endpoint.ip == "91.234.33.20"]

    assert to_c2
    assert all(e.status.value == "failure" and e.activity == "refuse" for e in to_c2)


def test_invalid_actions_are_rejected():
    sim = Simulator(load_scenario("brute_force_c2"))
    with pytest.raises(SimulationActionError):
        sim.apply_action("block_ip", "not-an-ip")
    with pytest.raises(SimulationActionError):
        sim.apply_action("wipe_host", "srv-web-01")


def test_time_cannot_move_backwards():
    sim = Simulator(load_scenario("background_only"))
    sim.run_script()
    with pytest.raises(ValueError, match="backwards"):
        sim.run_until(sim.spec.start)
