"""The audit sequence as a change watermark.

The workspace UI assembles one snapshot from several reads (simulation, incident list, audit,
incident detail, graph) and treats it as coherent only if the highest audit sequence is the same
before and after those reads (frontend/src/investigation/useWorkspace.ts). That is sound only if
every command that changes what those reads return also appends an audit record, under the same
lock, and the sequence only grows within a generation. These tests pin that contract; they do not
change it.
"""

from argos_core.records import ActionType
from fastapi.testclient import TestClient

import main

C2, SOURCE = "91.234.33.20", "185.220.101.45"


def _mark(platform) -> int:
    return max((r.sequence for r in platform.audit), default=0)


def test_every_investigation_command_advances_the_audit_sequence(attack):
    gen = attack.generation_id
    incident = next(iter(attack.investigator.incidents.values()))
    actions = {a.target: a for a in attack.investigator.incident_actions(incident.incident_id)}
    marks = [_mark(attack)]

    attack.reject(actions[C2].action_id, approver="dana", reason="", generation_id=gen)
    marks.append(_mark(attack))
    attack.create_action(
        incident.incident_id,
        action_type=ActionType.BLOCK_IP,
        target=C2,
        rationale="reconsidered",
        analyst="dana",
        generation_id=gen,
    )
    marks.append(_mark(attack))
    attack.approve(actions[SOURCE].action_id, approver="dana", reason="", generation_id=gen)
    marks.append(_mark(attack))
    attack.verify(incident.incident_id, generation_id=gen)
    marks.append(_mark(attack))

    assert all(a < b for a, b in zip(marks, marks[1:], strict=False)), marks
    sequences = [r.sequence for r in attack.audit]
    assert sequences == list(range(1, len(sequences) + 1))


def test_reads_do_not_advance_the_audit_sequence():
    client = TestClient(main.app)
    sim = client.post("/api/simulations", json={"scenario_id": "brute_force_c2", "seed": 7}).json()
    incident_id = sim["incident_ids"][0]
    before = client.get("/api/audit").json()
    for path in (
        "/api/simulations/current",
        "/api/incidents",
        f"/api/incidents/{incident_id}",
        f"/api/incidents/{incident_id}/graph",
        "/api/audit",
    ):
        assert client.get(path).status_code == 200
    assert client.get("/api/audit").json() == before


def test_a_new_generation_starts_a_new_sequence(attack):
    first = attack.generation_id
    assert _mark(attack) > 0
    attack.run_scenario("background_only", 7)
    assert attack.generation_id != first
    assert _mark(attack) == 0


def test_simulation_metadata_changes_only_with_the_audit_sequence(attack):
    """The UI publishes the simulation clock, event count and incident IDs read between the two
    audit reads, so none of them may change without an audit record."""
    gen = attack.generation_id
    incident = next(iter(attack.investigator.incidents.values()))
    actions = {a.target: a for a in attack.investigator.incident_actions(incident.incident_id)}

    def observe():
        info = attack.info()
        return (info.now, info.event_count, tuple(attack.investigator.incidents)), _mark(attack)

    steps = [
        lambda: attack.approve(
            actions[SOURCE].action_id, approver="dana", reason="", generation_id=gen
        ),
        lambda: attack.verify(incident.incident_id, generation_id=gen),
        lambda: attack.approve(
            actions[C2].action_id, approver="dana", reason="", generation_id=gen
        ),
        lambda: attack.verify(incident.incident_id, generation_id=gen),
    ]
    clocks = []
    for step in steps:
        (meta, mark) = observe()
        step()
        (changed, moved) = observe()
        assert changed == meta or moved > mark
        clocks.append(changed[0])
    # Verification really does move the clock, so the check above is not vacuous.
    assert clocks[1] > clocks[0] and clocks[3] > clocks[2]
