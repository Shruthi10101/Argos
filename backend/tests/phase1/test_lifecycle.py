"""Full investigation lifecycles through the platform, including insufficient responses."""

import pytest
from argos_core.evidence import validate_evidence
from argos_core.transitions import ActionStatus, IncidentStatus, InvestigationState

C2, SOURCE = "91.234.33.20", "185.220.101.45"


def _incident(platform):
    [incident] = platform.investigator.incidents.values()
    actions = {a.target: a for a in platform.investigator.incident_actions(incident.incident_id)}
    return incident, actions


def _assert_all_evidence_valid(platform):
    inv = platform.investigator
    problems = validate_evidence(
        platform.events,
        detections=inv.detections.values(),
        hypotheses=[h for hs in inv.hypotheses.values() for h in hs],
        actions=inv.actions.values(),
        verifications=[v for vs in inv.verifications.values() for v in vs],
        edges=platform.graph.edges(),
    )
    assert problems == []


def test_insufficient_response_then_correct_response(attack):
    incident, actions = _incident(attack)

    # 1. Block only the brute-force source: the C2 channel keeps beaconing.
    attack.approve(
        actions[SOURCE].action_id,
        approver="dana",
        reason="block attacker",
        generation_id=attack.generation_id,
    )
    first = attack.verify(incident.incident_id, generation_id=attack.generation_id)

    assert not first.passed
    failed = {c.check_id: c for c in first.checks if not c.passed}
    assert set(failed) == {f"channel_stopped:{C2}"}
    beacon_events = [attack.events.get(i) for i in failed[f"channel_stopped:{C2}"].event_ids]
    assert all(e.dst_endpoint.ip == C2 and e.status.value == "success" for e in beacon_events)
    # The incident is not contained, but that says nothing about the source block itself:
    # nobody retried from that address, so its effect is unverified and it stays executed.
    assert actions[SOURCE].status is ActionStatus.EXECUTED
    assert [o.outcome.value for o in first.action_outcomes] == ["unverified"]
    assert incident.status is IncidentStatus.OPEN
    assert incident.investigation_state is InvestigationState.AWAITING_APPROVAL
    assert actions[C2].status is ActionStatus.PROPOSED  # untried proposals stay available

    # 2. Block the C2 destination: verification passes and the incident resolves.
    attack.approve(
        actions[C2].action_id,
        approver="dana",
        reason="contain C2",
        generation_id=attack.generation_id,
    )
    second = attack.verify(incident.incident_id, generation_id=attack.generation_id)

    assert second.passed
    assert second.window_start > first.window_start
    refused = next(c for c in second.checks if c.check_id == f"channel_stopped:{C2}")
    assert all(attack.events.get(i).status.value == "failure" for i in refused.event_ids)
    assert actions[C2].status is ActionStatus.VERIFIED
    assert actions[SOURCE].status is ActionStatus.EXECUTED  # not credited with the resolution
    assert incident.status is IncidentStatus.RESOLVED
    assert incident.investigation_state is InvestigationState.RESOLVED
    assert actions["admin"].status is ActionStatus.PROPOSED  # never approved, never run
    _assert_all_evidence_valid(attack)


def test_disabling_the_account_alone_is_insufficient(attack):
    incident, actions = _incident(attack)
    attack.approve(
        actions["admin"].action_id, approver="dana", reason="", generation_id=attack.generation_id
    )
    result = attack.verify(incident.incident_id, generation_id=attack.generation_id)

    assert not result.passed
    assert incident.status is IncidentStatus.OPEN


def test_blocking_an_unrelated_ip_is_insufficient(attack):
    from argos_core.records import ActionType

    incident, _ = _incident(attack)
    wrong = attack.create_action(
        incident.incident_id,
        action_type=ActionType.BLOCK_IP,
        target="198.51.100.1",
        rationale="",
        analyst="dana",
        generation_id=attack.generation_id,
    )
    attack.approve(wrong.action_id, approver="dana", reason="", generation_id=attack.generation_id)
    assert not attack.verify(incident.incident_id, generation_id=attack.generation_id).passed


@pytest.mark.parametrize("seed", [1, 2, 3, 7, 11])
def test_blocking_c2_resolves_across_seeds(platform, seed):
    platform.run_scenario("brute_force_c2", seed=seed)
    incident, actions = _incident(platform)
    platform.approve(
        actions[C2].action_id, approver="dana", reason="", generation_id=platform.generation_id
    )

    assert platform.verify(incident.incident_id, generation_id=platform.generation_id).passed
    assert incident.status is IncidentStatus.RESOLVED
    _assert_all_evidence_valid(platform)


@pytest.mark.parametrize("scenario", ["admin_typo_lookalike", "background_only"])
@pytest.mark.parametrize("seed", [1, 2, 3, 7, 11])
def test_benign_scenarios_propose_nothing(platform, scenario, seed):
    platform.run_scenario(scenario, seed=seed)
    inv = platform.investigator

    assert inv.actions == {}
    assert all(i.status is IncidentStatus.CLOSED_BENIGN for i in inv.incidents.values())
    _assert_all_evidence_valid(platform)


def test_new_detection_reopens_a_resolved_incident(investigator_factory, make_event):
    from argos_core.detections import Detection
    from argos_core.entities import EntityKind, EntityRef
    from argos_core.records import Incident

    from tests.phase1.conftest import NOW

    event = make_event("2026-06-28 09:00:00 LOGIN_SUCCESS user=admin ip=10.0.0.34")
    investigator, _ = investigator_factory([event])
    detection = Detection(
        detection_id="d1",
        detector_id="test",
        detector_version="1",
        title="t",
        description="d",
        time=event.time,
        first_time=event.time,
        event_ids=(event.event_id,),
        entities=(EntityRef(kind=EntityKind.USER, value="admin"),),
        score=0.1,
    )
    incident = Incident(
        incident_id="i1",
        title="t",
        first_seen=event.time,
        last_seen=event.time,
        detection_ids=["d1"],
        event_ids=[event.event_id],
    )
    investigator.on_detection(incident, detection, created=True, now=NOW)
    assert incident.investigation_state is InvestigationState.ASSESSED  # undetermined

    incident.investigation_state = InvestigationState.RESOLVED  # as if resolved earlier
    incident.status = IncidentStatus.RESOLVED
    investigator.on_detection(
        incident, detection.model_copy(update={"detection_id": "d2"}), created=False, now=NOW
    )

    assert incident.status is IncidentStatus.OPEN
    reopened = [r for r in investigator.audit if r.after == "reopened"]
    assert reopened and reopened[0].before == "resolved"
