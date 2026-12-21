"""Competing hypotheses: the attack and its benign look-alike must be told apart by evidence."""

import pytest
from argos_core.records import HypothesisKind
from argos_investigation.response import Verdict

from tests.phase1.conftest import NOW, ts


def _assess(investigator_factory, make_event, lines):
    from argos_core.entities import HostDirectory  # noqa: F401  (directory comes from factory)
    from argos_detection.correlation import Correlator
    from argos_detection.detectors import default_detectors

    events = make_event.many(lines)
    investigator, directory = investigator_factory(events)
    detectors = default_detectors(directory, batch=True)
    correlator = Correlator()
    for event in events:
        for detector in detectors:
            for detection in detector.process(event):
                result = correlator.add(detection)
                investigator.on_detection(
                    result.incident, detection, created=result.created, now=NOW
                )
    return investigator


WEB = "host=srv-web-01 dst=10.0.0.12"


def _attack_lines(failures=14):
    lines = [f"{ts(0)} LOGIN_SUCCESS user=alice ip=10.0.0.51 {WEB}"]
    lines += [
        f"{ts(1 + i * 0.05)} FAILED_LOGIN user=admin ip=185.220.101.45 {WEB}"
        for i in range(failures)
    ]
    lines.append(f"{ts(2)} LOGIN_SUCCESS user=admin ip=185.220.101.45 {WEB}")
    lines += [
        f"{ts(5 + i * 5 + (i % 2) * 0.1)} OUTBOUND_CONNECTION src=10.0.0.12 "
        "dst=91.234.33.20 port=4444 protocol=TCP host=srv-web-01"
        for i in range(7)
    ]
    return lines


def _typo_lines(failures=3, user="admin", src="10.0.0.34"):
    return [
        f"{ts(0)} LOGIN_SUCCESS user={user} ip={src} {WEB}",
        *[f"{ts(60 + i * 0.3)} FAILED_LOGIN user={user} ip={src} {WEB}" for i in range(failures)],
        f"{ts(62)} LOGIN_SUCCESS user={user} ip={src} {WEB}",
    ]


def test_attack_ranks_credential_compromise_first(investigator_factory, make_event):
    investigator = _assess(investigator_factory, make_event, _attack_lines())
    [incident_id] = investigator.incidents
    top = investigator.hypotheses[incident_id][0]

    assert top.template_id == "credential_compromise"
    assert top.kind is HypothesisKind.MALICIOUS
    assert top.score == 1.0
    assert investigator.verdicts[incident_id] is Verdict.MALICIOUS
    assert all(p.passed for p in top.predicates)
    assert all(p.event_ids for h in investigator.hypotheses[incident_id] for p in h.predicates)


def test_benign_lookalike_ranks_user_typo_first(investigator_factory, make_event):
    investigator = _assess(investigator_factory, make_event, _typo_lines())
    [incident_id] = investigator.incidents
    ranked = investigator.hypotheses[incident_id]

    assert ranked[0].template_id == "user_typo"
    assert ranked[0].score == 1.0
    assert investigator.verdicts[incident_id] is Verdict.BENIGN
    assert next(h for h in ranked if h.template_id == "credential_compromise").score == 0.0
    assert investigator.actions == {}  # a benign verdict proposes nothing


def test_stale_service_credentials(investigator_factory, make_event):
    lines = [
        f"{ts(0)} LOGIN_SUCCESS user=svc-backup ip=10.0.0.40 {WEB}",
        *[f"{ts(60 + i)} FAILED_LOGIN user=svc-backup ip=10.0.0.40 {WEB}" for i in range(8)],
        f"{ts(68.5)} LOGIN_SUCCESS user=svc-backup ip=10.0.0.40 {WEB}",
    ]
    investigator = _assess(investigator_factory, make_event, lines)
    [incident_id] = investigator.incidents
    top = investigator.hypotheses[incident_id][0]

    assert top.template_id == "stale_service_credentials"
    assert investigator.verdicts[incident_id] is Verdict.BENIGN


def test_external_brute_force_without_follow_on_is_still_malicious(
    investigator_factory, make_event
):
    investigator = _assess(investigator_factory, make_event, _attack_lines()[:16])
    [incident_id] = investigator.incidents
    top = investigator.hypotheses[incident_id][0]

    assert top.template_id == "credential_compromise"
    assert top.score == 0.5  # many failures, external, new source; no C2 evidence yet
    assert investigator.verdicts[incident_id] is Verdict.MALICIOUS


@pytest.mark.parametrize("failures", [6, 7, 8, 9])
def test_ambiguous_internal_failures_are_not_called_malicious(
    investigator_factory, make_event, failures
):
    investigator = _assess(investigator_factory, make_event, _typo_lines(failures=failures))
    [incident_id] = investigator.incidents
    assert investigator.verdicts[incident_id] is not Verdict.MALICIOUS
    assert investigator.actions == {}


def test_hypotheses_are_deterministic(investigator_factory, make_event):
    from tests.phase1.conftest import EventFactory

    first = _assess(investigator_factory, EventFactory(), _attack_lines())
    second = _assess(investigator_factory, EventFactory(), _attack_lines())
    assert [h.model_dump() for hs in first.hypotheses.values() for h in hs] == [
        h.model_dump() for hs in second.hypotheses.values() for h in hs
    ]
