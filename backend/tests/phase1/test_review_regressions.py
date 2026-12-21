"""Regression tests for the independent review of PR #4 (findings H1-H4, M1-M4).

Each test reproduces a defect the review demonstrated. The browser part of M1 is covered by
frontend/e2e/dashboard.e2e.mjs.
"""

import threading
from datetime import timedelta

import pytest
from argos_api.analyze import run_batch
from argos_api.platform import Platform, StaleSimulationError
from argos_core.detections import Detection
from argos_core.entities import EntityKind, EntityRef, HostDirectory
from argos_core.evidence import validate_evidence
from argos_core.records import ActionType
from argos_core.transitions import ActionStatus, InvestigationState
from argos_detection.correlation import Correlator
from argos_detection.detectors import FailedThenSuccessfulLogin
from argos_ingestion.normalize import normalize_text
from argos_investigation.response import Verdict, _verify_action
from fastapi.testclient import TestClient

import main
from tests.phase1.conftest import EventFactory

C2, SOURCE = "91.234.33.20", "185.220.101.45"


def _scores(analysis):
    return {
        h.template_id: h.score for hypotheses in analysis.hypotheses.values() for h in hypotheses
    }


# ------------------------------------------------------------------ H1: follow-on scoping

AUTH_ONLY = [
    "2026-01-01 11:00:00 FAILED_LOGIN user=alice ip=1.1.1.1 host=A count=3",
    "2026-01-01 11:02:00 LOGIN_SUCCESS user=alice ip=1.1.1.1 host=A",
]
UNRELATED_EARLIER = [
    "2026-01-01 10:00:00 LOGIN_SUCCESS user=alice ip=10.0.0.2 host=B",
    "2026-01-01 10:01:00 OUTBOUND_CONNECTION host=B src=10.0.0.3 dst=8.8.8.8 port=443",
]


@pytest.mark.parametrize("reverse", [False, True])
def test_h1_unrelated_earlier_activity_does_not_turn_a_benign_login_malicious(reverse):
    """The review's reproduction: a connection 61 minutes *before* the suspicious login, on a
    different host, made the incident malicious (0.300 -> 0.500) and proposed 3 actions."""
    alone = run_batch("\n".join(AUTH_ONLY))
    lines = UNRELATED_EARLIER + AUTH_ONLY
    combined = run_batch("\n".join(reversed(lines) if reverse else lines))

    assert set(alone.verdicts.values()) == {Verdict.BENIGN}
    assert _scores(alone) == {
        "credential_compromise": 0.3,
        "user_typo": 0.556,
        "stale_service_credentials": 0.286,
    }
    # The earlier first-seen connection is still detected and correlated (shared user)...
    assert {d.detector_id for d in combined.detections} == {
        "net.first_seen_destination_after_login",
        "auth.failed_then_successful_login",
    }
    assert len(combined.incidents) == 1
    # ...but it changes nothing: same verdict, same scores, nothing proposed.
    assert set(combined.verdicts.values()) == {Verdict.BENIGN}
    assert _scores(combined) == _scores(alone)
    assert combined.actions == [] and alone.actions == []


def _hypothesis(analysis, template_id):
    [hypothesis] = [
        h for hs in analysis.hypotheses.values() for h in hs if h.template_id == template_id
    ]
    return {p.predicate_id: p for p in hypothesis.predicates}


def test_h1_follow_on_on_the_same_host_before_the_login_is_not_counted():
    analysis = run_batch(
        "\n".join(
            [
                "2026-01-01 10:58:00 LOGIN_SUCCESS user=bob ip=10.0.0.7 host=A",
                "2026-01-01 10:59:00 OUTBOUND_CONNECTION host=A src=10.0.0.9 dst=8.8.8.8 port=443",
                *AUTH_ONLY,
            ]
        )
    )
    compromise = _hypothesis(analysis, "credential_compromise")
    typo = _hypothesis(analysis, "user_typo")
    assert not compromise["new_destination"].passed
    assert "began before the login" in compromise["new_destination"].detail
    assert typo["no_follow_on"].passed


def test_h1_follow_on_from_the_login_target_after_the_login_counts():
    analysis = run_batch(
        "\n".join(
            [
                *AUTH_ONLY,
                "2026-01-01 11:05:00 OUTBOUND_CONNECTION host=A src=10.0.0.9 dst=8.8.8.8 port=443",
            ]
        )
    )
    compromise = _hypothesis(analysis, "credential_compromise")
    assert compromise["new_destination"].passed
    assert not _hypothesis(analysis, "user_typo")["no_follow_on"].passed


def test_h1_follow_on_after_a_login_without_a_target_neither_supports_nor_rules_out():
    """Pasted logs often omit the login target: the connection can be neither tied to the login
    nor excluded, so it supports no hypothesis."""
    analysis = run_batch(
        "\n".join(
            [
                "2026-01-01 11:00:00 FAILED_LOGIN user=alice ip=1.1.1.1 count=3",
                "2026-01-01 11:02:00 LOGIN_SUCCESS user=alice ip=1.1.1.1",
                "2026-01-01 11:05:00 OUTBOUND_CONNECTION src=10.0.0.9 dst=8.8.8.8 port=443",
            ]
        )
    )
    compromise = _hypothesis(analysis, "credential_compromise")
    typo = _hypothesis(analysis, "user_typo")
    assert not compromise["new_destination"].passed
    assert "the login records no target" in compromise["new_destination"].detail
    assert not typo["no_follow_on"].passed


def test_h1_proposals_come_only_from_evidence_supporting_the_hypothesis():
    beacons = [
        f"2026-01-01 11:{5 + 5 * i:02d}:00 OUTBOUND_CONNECTION host=A src=10.0.0.9 "
        f"dst={C2} port=4444"
        for i in range(6)
    ]
    analysis = run_batch(
        "\n".join(
            [
                *UNRELATED_EARLIER,
                f"2026-01-01 11:00:00 FAILED_LOGIN user=alice ip={SOURCE} host=A count=14",
                f"2026-01-01 11:02:00 LOGIN_SUCCESS user=alice ip={SOURCE} host=A",
                *beacons,
            ]
        )
    )
    assert len(analysis.incidents) == 1
    assert set(analysis.verdicts.values()) == {Verdict.MALICIOUS}
    targets = {(a.action_type.value, a.target) for a in analysis.actions}
    assert targets == {("block_ip", C2), ("disable_account", "alice"), ("block_ip", SOURCE)}
    known = {e.event_id for e in analysis.events}
    unrelated = {e.event_id for e in analysis.events if "8.8.8.8" in (e.metadata.original or "")}
    for action in analysis.actions:
        assert set(action.evidence_event_ids) <= known
        assert not set(action.evidence_event_ids) & unrelated


# ------------------------------------------------------------------ H2: target identity


def _login_detections(lines: list[str]) -> list[Detection]:
    make = EventFactory()
    events = make.many(lines)
    directory = HostDirectory()
    for event in events:
        directory.learn(event)
    detector = FailedThenSuccessfulLogin(directory)
    return [d for event in events for d in detector.process(event)]


def test_h2_logins_to_different_unbound_ips_are_not_combined():
    found = _login_detections(
        [
            "2026-01-01 01:00:00 FAILED_LOGIN user=a ip=1.1.1.1 count=14 dst=10.0.0.1",
            "2026-01-01 01:02:00 LOGIN_SUCCESS user=a ip=1.1.1.1 dst=10.0.0.2",
        ]
    )
    assert found == []


def test_h2_logins_to_the_same_unbound_ip_are_combined():
    [detection] = _login_detections(
        [
            "2026-01-01 01:00:00 FAILED_LOGIN user=a ip=1.1.1.1 count=14 dst=10.0.0.1",
            "2026-01-01 01:02:00 LOGIN_SUCCESS user=a ip=1.1.1.1 dst=10.0.0.1",
        ]
    )
    assert detection.attributes["target"] == "ip:10.0.0.1"
    assert EntityRef(kind=EntityKind.IP, value="10.0.0.1") in detection.entities


def test_h2_hostname_and_ip_of_the_same_known_host_are_combined():
    [detection] = _login_detections(
        [
            "2026-01-01 01:00:00 FAILED_LOGIN user=a ip=1.1.1.1 count=4 host=srv dst=10.0.0.5",
            "2026-01-01 01:02:00 LOGIN_SUCCESS user=a ip=1.1.1.1 dst=10.0.0.5",
        ]
    )
    assert detection.attributes["target"] == "host:srv"


def test_h2_a_missing_target_is_distinct_from_a_recorded_one():
    assert (
        _login_detections(
            [
                "2026-01-01 01:00:00 FAILED_LOGIN user=a ip=1.1.1.1 count=4",
                "2026-01-01 01:02:00 LOGIN_SUCCESS user=a ip=1.1.1.1 dst=10.0.0.5",
            ]
        )
        == []
    )
    [both_missing] = _login_detections(
        [
            "2026-01-01 01:00:00 FAILED_LOGIN user=a ip=1.1.1.1 count=4",
            "2026-01-01 01:02:00 LOGIN_SUCCESS user=a ip=1.1.1.1",
        ]
    )
    assert both_missing.attributes["target"] == ""
    assert "target not recorded" in both_missing.description


def test_h2_review_reproduction_through_analyze(client):
    logs = (
        "2026-01-01 01:00:00 FAILED_LOGIN user=a ip=1.1.1.1 count=14 dst=10.0.0.1\n"
        "2026-01-01 01:02:00 LOGIN_SUCCESS user=a ip=1.1.1.1 dst=10.0.0.2"
    )
    body = client.post("/analyze", json={"logs": logs}).json()
    assert body["incident_title"] == "No detections in the supplied logs"
    assert body["risk"]["score"] == 0.0


# ------------------------------------------------------------------ H3: per-action verification


def _attack_incident(platform):
    [incident] = platform.investigator.incidents.values()
    actions = {a.target: a for a in platform.investigator.incident_actions(incident.incident_id)}
    return incident, actions


def test_h3_unrelated_custom_action_is_not_verified_by_the_incident_resolving(attack):
    incident, actions = _attack_incident(attack)
    gen = attack.generation_id
    unrelated = attack.create_action(
        incident.incident_id,
        action_type=ActionType.BLOCK_IP,
        target="8.8.4.4",
        rationale="suspected infrastructure",
        analyst="dana",
        generation_id=gen,
    )
    # Never attach unrelated evidence: nothing in the incident involves 8.8.4.4.
    assert unrelated.evidence_event_ids == ()
    assert unrelated.basis.value == "analyst"

    attack.approve(unrelated.action_id, approver="dana", reason="", generation_id=gen)
    attack.approve(actions[C2].action_id, approver="dana", reason="", generation_id=gen)
    result = attack.verify(incident.incident_id, generation_id=gen)

    assert result.passed and incident.investigation_state is InvestigationState.RESOLVED
    outcomes = {o.action_id: o for o in result.action_outcomes}
    assert outcomes[actions[C2].action_id].outcome.value == "verified"
    assert outcomes[unrelated.action_id].outcome.value == "unverified"
    assert outcomes[unrelated.action_id].event_ids == ()
    assert actions[C2].status is ActionStatus.VERIFIED
    assert unrelated.status is ActionStatus.EXECUTED  # was VERIFIED before the fix

    # The graph shows the analyst's action as a judgement with no supporting events.
    edges = [e for e in attack.graph.edges() if unrelated.action_id in (e.source, e.target)]
    assert edges and all(e.properties["basis"] == "analyst" and not e.event_ids for e in edges)
    inv = attack.investigator
    assert (
        validate_evidence(
            attack.events,
            detections=inv.detections.values(),
            actions=inv.actions.values(),
            verifications=[v for vs in inv.verifications.values() for v in vs],
            edges=attack.graph.edges(),
        )
        == []
    )


def test_h3_custom_action_cites_only_events_involving_its_target(attack):
    incident, actions = _attack_incident(attack)
    attack.reject(
        actions[C2].action_id, approver="dana", reason="", generation_id=attack.generation_id
    )
    manual = attack.create_action(
        incident.incident_id,
        action_type=ActionType.BLOCK_IP,
        target=C2,
        rationale="",
        analyst="dana",
        generation_id=attack.generation_id,
    )
    cited = [attack.events.get(i) for i in manual.evidence_event_ids]
    assert cited and all(C2 in (e.src_endpoint.ip, e.dst_endpoint.ip) for e in cited)


def test_h3_a_block_that_lets_traffic_through_fails_on_its_own(make_event):
    from argos_core.records import Action

    action = Action(
        action_id="a",
        incident_id="i",
        action_type=ActionType.BLOCK_IP,
        target=C2,
        rationale="",
        proposed_by="dana",
        basis="analyst",
    )
    through = make_event(f"2026-01-01 12:00:00 OUTBOUND_CONNECTION src=10.0.0.9 dst={C2} port=1")
    refused = make_event(f"2026-01-01 12:01:00 FIREWALL_BLOCK src=10.0.0.9 dst={C2} port=1")
    assert _verify_action(action, [through, refused]).outcome.value == "failed"
    assert _verify_action(action, [refused]).outcome.value == "verified"
    assert _verify_action(action, []).outcome.value == "unverified"


def test_h3_disabled_account_outcomes(make_event):
    from argos_core.records import Action

    action = Action(
        action_id="a",
        incident_id="i",
        action_type=ActionType.DISABLE_ACCOUNT,
        target="admin",
        rationale="",
        proposed_by="dana",
        basis="analyst",
    )
    ok = make_event("2026-01-01 12:00:00 LOGIN_SUCCESS user=admin ip=10.0.0.3 host=A")
    refused = make_event("2026-01-01 12:01:00 FAILED_LOGIN user=admin ip=10.0.0.3 host=A")
    assert _verify_action(action, [ok]).outcome.value == "failed"
    assert _verify_action(action, [refused]).outcome.value == "verified"
    assert _verify_action(action, []).outcome.value == "unverified"


# ------------------------------------------------------------------ H4: concurrency, staleness


@pytest.fixture
def shared_platform():
    platform = Platform()
    previous = main.app.state.platform
    main.app.state.platform = platform
    yield platform
    main.app.state.platform = previous


def _interleave(platform, method_name, first_call, second_call, monkeypatch):
    """Run ``first_call`` and pause it right after its command (``method_name``) returns, then
    let ``second_call`` replace the simulation from another client. Before the fix the lock was
    released at that point, so ``second_call`` completed and ``first_call`` described its state.
    With the fix ``second_call`` waits for the lock; the pause just times out."""
    original = getattr(platform, method_name)
    paused, second_done = threading.Event(), threading.Event()

    def pausing(*args, **kwargs):
        result = original(*args, **kwargs)
        if not paused.is_set():
            paused.set()
            second_done.wait(timeout=0.5)
        return result

    monkeypatch.setattr(platform, method_name, pausing)
    results = {}

    def first():
        results["first"] = first_call(TestClient(main.app))

    def second():
        assert paused.wait(timeout=10)
        results["second"] = second_call(TestClient(main.app))
        second_done.set()

    threads = [threading.Thread(target=first), threading.Thread(target=second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    return results


def test_h4_a_simulation_response_is_never_another_clients_simulation(shared_platform, monkeypatch):
    def run(scenario, seed):
        return lambda c: c.post(
            "/api/simulations", json={"scenario_id": scenario, "seed": seed}
        ).json()

    results = _interleave(
        shared_platform,
        "run_scenario",
        run("brute_force_c2", 87),
        run("background_only", 88),
        monkeypatch,
    )
    assert (results["first"]["scenario_id"], results["first"]["seed"]) == ("brute_force_c2", 87)
    assert len(results["first"]["incident_ids"]) == 1
    assert (results["second"]["scenario_id"], results["second"]["seed"]) == (
        "background_only",
        88,
    )
    assert results["first"]["generation_id"] != results["second"]["generation_id"]


def test_h4_a_verification_response_belongs_to_the_verified_simulation(
    shared_platform, monkeypatch
):
    shared_platform.run_scenario("brute_force_c2")
    gen = shared_platform.generation_id
    incident, actions = _attack_incident(shared_platform)
    shared_platform.approve(actions[C2].action_id, approver="dana", reason="", generation_id=gen)

    results = _interleave(
        shared_platform,
        "verify",
        lambda c: c.post(
            f"/api/incidents/{incident.incident_id}/verify", json={"generation_id": gen}
        ),
        lambda c: c.post("/api/simulations", json={"scenario_id": "background_only"}),
        monkeypatch,
    )
    verified = results["first"]
    assert verified.status_code == 200, verified.text  # was 404: the incident had been replaced
    body = verified.json()
    assert body["generation_id"] == gen
    assert body["incident"]["incident_id"] == incident.incident_id
    assert body["incident"]["status"] == "resolved"
    assert results["second"].status_code == 201


def test_h4_an_approval_for_a_replaced_simulation_is_refused(client):
    first = client.post("/api/simulations", json={"scenario_id": "brute_force_c2"}).json()
    incident_id = first["incident_ids"][0]
    action_id = client.get(f"/api/incidents/{incident_id}").json()["actions"][0]["action_id"]

    # Same scenario and seed: same deterministic incident and action IDs, new generation.
    second = client.post("/api/simulations", json={"scenario_id": "brute_force_c2"}).json()
    assert second["incident_ids"] == first["incident_ids"]
    assert second["generation_id"] != first["generation_id"]

    stale = {"approver": "dana", "generation_id": first["generation_id"]}
    for path, body in [
        (f"/api/actions/{action_id}/approve", stale),
        (f"/api/actions/{action_id}/reject", stale),
        (f"/api/incidents/{incident_id}/verify", {"generation_id": first["generation_id"]}),
        (
            f"/api/incidents/{incident_id}/actions",
            {"action_type": "block_ip", "target": "203.0.113.9", **{"analyst": "dana"}}
            | {"generation_id": first["generation_id"]},
        ),
    ]:
        response = client.post(path, json=body)
        assert response.status_code == 409, path
        assert "replaced" in response.json()["detail"]
    platform = main.app.state.platform
    assert platform.simulator.env.blocked_ips == set()
    assert all(a.status is ActionStatus.PROPOSED for a in platform.investigator.actions.values())

    fresh = {"approver": "dana", "generation_id": second["generation_id"]}
    assert client.post(f"/api/actions/{action_id}/approve", json=fresh).status_code == 200


def test_h4_platform_refuses_stale_generations(attack):
    _, actions = _attack_incident(attack)
    with pytest.raises(StaleSimulationError):
        attack.approve(actions[C2].action_id, approver="dana", reason="", generation_id="old")


# ------------------------------------------------------------------ M2: out-of-order correlation


def _detection(detection_id, when, user="alice"):
    return Detection(
        detection_id=detection_id,
        detector_id="test",
        detector_version="1",
        title=detection_id,
        description="",
        time=when,
        first_time=when,
        event_ids=(detection_id,),
        entities=(EntityRef(kind=EntityKind.USER, value=user),),
        score=0.5,
    )


def test_m2_an_old_detection_delivered_late_does_not_join_a_newer_incident():
    from tests.phase1.conftest import NOW

    correlator = Correlator(window_minutes=120)
    newer = correlator.add(_detection("newer", NOW + timedelta(hours=24)))
    older = correlator.add(_detection("older", NOW))
    assert newer.created and older.created
    assert len(correlator.incidents) == 2


def test_m2_out_of_order_detections_within_the_window_still_join():
    from tests.phase1.conftest import NOW

    correlator = Correlator(window_minutes=120)
    correlator.add(_detection("newer", NOW + timedelta(minutes=90)))
    result = correlator.add(_detection("older", NOW))
    assert not result.created
    assert result.incident.first_seen == NOW


# ------------------------------------------------------------------ M3: timestamp overflow


@pytest.mark.parametrize(
    "line",
    [
        "0001-01-01T00:00:00+05:00 LOGIN_SUCCESS user=a",
        "9999-12-31T23:59:59-05:00 LOGIN_SUCCESS user=a",
    ],
)
def test_m3_out_of_range_timestamps_are_skipped_not_500(client, line):
    result = normalize_text(line)
    assert result.events == []
    assert [s.reason for s in result.skipped] == ["invalid timestamp"]
    response = client.post("/analyze", json={"logs": line})
    assert response.status_code == 200
    assert response.json()["incident_title"] == "No detections in the supplied logs"


# ------------------------------------------------------------------ M4: reconsideration


def test_m4_a_rejected_action_can_be_reconsidered_as_a_new_attempt(attack):
    incident, actions = _attack_incident(attack)
    gen = attack.generation_id
    attack.reject(actions[C2].action_id, approver="dana", reason="looks benign", generation_id=gen)
    attack.approve(actions[SOURCE].action_id, approver="dana", reason="", generation_id=gen)
    assert not attack.verify(incident.incident_id, generation_id=gen).passed
    assert incident.investigation_state is InvestigationState.AWAITING_APPROVAL

    retry = attack.create_action(
        incident.incident_id,
        action_type=ActionType.BLOCK_IP,
        target=C2,
        rationale="beaconing continued after the source block",
        analyst="erin",
        generation_id=gen,
    )
    assert retry.action_id != actions[C2].action_id
    assert retry.supersedes == actions[C2].action_id
    assert actions[C2].status is ActionStatus.REJECTED  # the earlier decision stands
    # A second reconsideration while this one is open is refused.
    with pytest.raises(Exception, match="already exists"):
        attack.create_action(
            incident.incident_id,
            action_type=ActionType.BLOCK_IP,
            target=C2,
            rationale="",
            analyst="erin",
            generation_id=gen,
        )

    attack.approve(retry.action_id, approver="erin", reason="", generation_id=gen)
    assert attack.verify(incident.incident_id, generation_id=gen).passed
    assert incident.investigation_state is InvestigationState.RESOLVED

    history = [r for r in attack.audit if r.subject_id == actions[C2].action_id]
    assert [(r.before, r.after) for r in history] == [(None, "proposed"), ("proposed", "rejected")]
    proposed = next(r for r in attack.audit if r.subject_id == retry.action_id)
    assert f"reconsiders rejected action {actions[C2].action_id}" in proposed.detail


def test_m4_an_active_action_cannot_be_duplicated(attack):
    incident, _ = _attack_incident(attack)
    with pytest.raises(Exception, match="already exists"):
        attack.create_action(
            incident.incident_id,
            action_type=ActionType.BLOCK_IP,
            target=C2,
            rationale="",
            analyst="dana",
            generation_id=attack.generation_id,
        )
