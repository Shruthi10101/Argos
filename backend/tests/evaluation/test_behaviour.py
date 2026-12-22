"""Evaluator-owned behavioural support criteria (EVALUATION.md §7), on hand-built evidence.

Each case states which behaviour is claimed and why the finding is or is not supported. Several
cases have a majority of malicious citations and are still unsupported.
"""

from datetime import UTC, datetime, timedelta

import pytest
from argos_evaluation.behaviour import (
    BENIGN_CORE,
    MISSING_ATTRIBUTE,
    NO_CRITERION,
    SHORT_SERIES,
    TOO_FEW_GUESSES,
    WRONG_BEHAVIOUR,
    support,
)
from argos_evaluation.metrics import attribute
from argos_evaluation.observe import DetectionObs, EventLabel, EventObs

T0 = datetime(2026, 1, 1, tzinfo=UTC)
A_GUESS = EventLabel("actor-0", True, "credential_access")
A_C2 = EventLabel("actor-0", True, "command_and_control")
A_DISCOVERY = EventLabel("actor-0", True, "discovery")
B_GUESS = EventLabel("actor-1", True, "credential_access")
TYPO = EventLabel("actor-2", False, "typo_login")
BG_LOGIN = EventLabel("bg-login-alice", False, "background")
BG_NET = EventLabel("bg-net-web", False, "background")


def _case(spec):
    """spec: list of (event_id, label, host). Events are one minute apart, in list order."""
    events = {
        eid: EventObs(eid, T0 + timedelta(minutes=k), k, host)
        for k, (eid, _, host) in enumerate(spec)
    }
    labels = {eid: label for eid, label, _ in spec}
    return events, labels


def _login(ids, success):
    return DetectionObs(
        "d", "auth.failed_then_successful_login", ids, success, {"success_event_id": success}
    )


def _first_seen(login, connection):
    return DetectionObs(
        "d",
        "net.first_seen_destination_after_login",
        (login, connection),
        connection,
        {"login_event_id": login},
    )


def _beacon(ids):
    return DetectionObs("d", "net.beacon_periodicity", ids, ids[-1])


def _roles(found):
    return (set(found.essential), set(found.context), set(found.unrelated))


# ----------------------------------------------------------------------------- login rule


def test_login_valid_guessing_then_success():
    events, labels = _case([(f"f{k}", A_GUESS, "web") for k in range(3)] + [("s", A_GUESS, "web")])
    found = support(_login(("f0", "f1", "f2", "s"), "s"), events, labels)
    assert found.supported and found.actor == "actor-0"
    assert _roles(found) == ({"f0", "f1", "f2", "s"}, set(), set())


def test_login_lookalike_typo_is_unsupported():
    events, labels = _case([(f"f{k}", TYPO, "web") for k in range(3)] + [("s", TYPO, "web")])
    found = support(_login(("f0", "f1", "f2", "s"), "s"), events, labels)
    assert not found.supported and found.reason == BENIGN_CORE
    assert _roles(found) == (set(), set(), {"f0", "f1", "f2", "s"})


def test_login_majority_malicious_but_benign_success_is_unsupported():
    # 3 of 4 citations are the attacker's, but the claimed success is a benign user's login.
    spec = [(f"f{k}", A_GUESS, "web") for k in range(3)] + [("s", BG_LOGIN, "web")]
    events, labels = _case(spec)
    detection = _login(("f0", "f1", "f2", "s"), "s")
    found = support(detection, events, labels)
    assert not found.supported and found.reason == BENIGN_CORE
    a = attribute(detection, events, labels)
    assert a.share_supported and not a.supported  # the old heuristic would have accepted it


def test_login_mixed_actors_without_enough_own_guesses_is_unsupported():
    # actor-1 succeeds after only 2 of its own guesses; 2 guesses are actor-0's.
    spec = [
        ("a0", A_GUESS, "web"),
        ("a1", A_GUESS, "web"),
        ("b0", B_GUESS, "web"),
        ("b1", B_GUESS, "web"),
        ("s", B_GUESS, "web"),
    ]
    events, labels = _case(spec)
    detection = _login(("a0", "a1", "b0", "b1", "s"), "s")
    found = support(detection, events, labels)
    assert not found.supported and found.reason == TOO_FEW_GUESSES
    assert attribute(detection, events, labels).share_supported  # 3 of 5 are actor-1's


def test_login_mixed_actors_with_enough_own_guesses_marks_the_rest_unrelated():
    spec = [(f"b{k}", B_GUESS, "web") for k in range(3)] + [("a0", A_GUESS, "web")]
    events, labels = _case(spec + [("s", B_GUESS, "web")])
    found = support(_login(("b0", "a0", "b1", "b2", "s"), "s"), events, labels)
    assert found.supported and found.actor == "actor-1"
    assert _roles(found) == ({"b0", "b1", "b2", "s"}, set(), {"a0"})


def test_login_success_of_an_unclaimed_behaviour_is_unsupported():
    spec = [(f"f{k}", A_GUESS, "web") for k in range(3)] + [("s", A_DISCOVERY, "web")]
    events, labels = _case(spec)
    found = support(_login(("f0", "f1", "f2", "s"), "s"), events, labels)
    assert not found.supported and found.reason == WRONG_BEHAVIOUR


def test_login_without_success_attribute_is_unsupported():
    events, labels = _case([("f0", A_GUESS, "web"), ("s", A_GUESS, "web")])
    detection = DetectionObs("d", "auth.failed_then_successful_login", ("f0", "s"))
    assert support(detection, events, labels).reason == MISSING_ATTRIBUTE


# ----------------------------------------------------------------------------- first-seen rule


def test_first_seen_after_the_attackers_own_login():
    events, labels = _case([("l", A_GUESS, "web"), ("c", A_C2, "web")])
    found = support(_first_seen("l", "c"), events, labels)
    assert found.supported and _roles(found) == ({"l", "c"}, set(), set())


def test_first_seen_benign_login_on_the_same_host_is_legitimate_context():
    events, labels = _case([("l", BG_LOGIN, "web"), ("c", A_C2, "web")])
    found = support(_first_seen("l", "c"), events, labels)
    assert found.supported and _roles(found) == ({"c"}, {"l"}, set())


def test_first_seen_benign_login_on_another_host_is_unrelated():
    events, labels = _case([("l", BG_LOGIN, "db"), ("c", A_C2, "web")])
    found = support(_first_seen("l", "c"), events, labels)
    assert found.supported and _roles(found) == ({"c"}, set(), {"l"})


def test_first_seen_another_attackers_login_is_unrelated():
    events, labels = _case([("l", B_GUESS, "web"), ("c", A_C2, "web")])
    found = support(_first_seen("l", "c"), events, labels)
    assert found.supported and found.actor == "actor-0"
    assert _roles(found) == ({"c"}, set(), {"l"})


def test_first_seen_benign_connection_after_attacker_login_is_unsupported():
    # Half the citations are the attacker's, but the claimed new destination is benign traffic.
    events, labels = _case([("l", A_GUESS, "web"), ("c", BG_NET, "web")])
    detection = _first_seen("l", "c")
    found = support(detection, events, labels)
    assert not found.supported and found.reason == BENIGN_CORE
    assert attribute(detection, events, labels).share_supported


def test_first_seen_connection_of_an_unclaimed_behaviour_is_unsupported():
    events, labels = _case([("l", A_GUESS, "web"), ("c", A_DISCOVERY, "web")])
    assert support(_first_seen("l", "c"), events, labels).reason == WRONG_BEHAVIOUR


# ----------------------------------------------------------------------------- beacon detector


def test_beacon_series_of_one_actor():
    events, labels = _case([(f"c{k}", A_C2, "web") for k in range(6)])
    found = support(_beacon(tuple(events)), events, labels)
    assert found.supported and len(found.essential) == 6 and not found.unrelated


def test_beacon_with_benign_connections_mixed_in_marks_them_unrelated():
    spec = [(f"c{k}", A_C2, "web") for k in range(6)] + [
        ("n0", BG_NET, "web"),
        ("n1", BG_NET, "web"),
    ]
    events, labels = _case(spec)
    found = support(_beacon(tuple(events)), events, labels)
    assert found.supported and found.unrelated == {"n0", "n1"}


def test_beacon_majority_malicious_but_short_series_is_unsupported():
    # 5 of 6 connections are the attacker's: not a periodic series of the attacker's own.
    events, labels = _case([(f"c{k}", A_C2, "web") for k in range(5)] + [("n0", BG_NET, "web")])
    detection = _beacon(tuple(events))
    found = support(detection, events, labels)
    assert not found.supported and found.reason == SHORT_SERIES
    assert attribute(detection, events, labels).share_supported


def test_beacon_split_between_two_actors_is_unsupported():
    b_c2 = EventLabel("actor-1", True, "command_and_control")
    spec = [(f"a{k}", A_C2, "web") for k in range(3)] + [(f"b{k}", b_c2, "web") for k in range(3)]
    events, labels = _case(spec)
    assert support(_beacon(tuple(events)), events, labels).reason == SHORT_SERIES


def test_beacon_over_unclaimed_malicious_events_is_unsupported():
    events, labels = _case([(f"x{k}", A_DISCOVERY, "web") for k in range(6)])
    assert support(_beacon(tuple(events)), events, labels).reason == WRONG_BEHAVIOUR


def test_beacon_over_benign_traffic_is_unsupported():
    events, labels = _case([(f"n{k}", BG_NET, "web") for k in range(6)])
    assert support(_beacon(tuple(events)), events, labels).reason == BENIGN_CORE


# ----------------------------------------------------------------------------- others


@pytest.mark.parametrize(
    ("alert_type", "label", "reason"),
    [
        ("brute_force", A_GUESS, None),
        ("possible_c2_beacon", A_C2, None),
        ("brute_force", A_C2, WRONG_BEHAVIOUR),
        ("brute_force", BG_LOGIN, BENIGN_CORE),
        ("port_scan", A_GUESS, NO_CRITERION),
    ],
)
def test_sensor_alert(alert_type, label, reason):
    events, labels = _case([("e", label, "web")])
    detection = DetectionObs("d", "ext.sensor_alert", ("e",), "e", {"alert_type": alert_type})
    found = support(detection, events, labels)
    assert found.reason == reason and found.supported == (reason is None)


def test_unknown_detector_has_no_criterion():
    events, labels = _case([("e", A_C2, "web")])
    found = support(DetectionObs("d", "new.detector", ("e",)), events, labels)
    assert not found.supported and found.reason == NO_CRITERION
