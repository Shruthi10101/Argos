"""Every detector has positive and negative fixtures (CLAUDE.md, testing conventions)."""

from argos_core.entities import HostDirectory
from argos_detection.detectors import (
    BeaconPeriodicity,
    ExternalAlert,
    FailedThenSuccessfulLogin,
    FirstSeenDestinationAfterLogin,
    default_detectors,
)

from tests.phase1.conftest import ts

ATTACKER, ADMIN_WS, WEB, C2 = "185.220.101.45", "10.0.0.34", "10.0.0.12", "91.234.33.20"


def _run(detector, directory, events):
    found = []
    for event in events:
        directory.learn(event)
        found += detector.process(event)
    return found


def _failures(n, src=ATTACKER, user="admin", start=0.0, host="srv-web-01", step=0.05):
    return [
        f"{ts(start + i * step)} FAILED_LOGIN user={user} ip={src} host={host} dst={WEB}"
        for i in range(n)
    ]


def _success(at, src=ATTACKER, user="admin", host="srv-web-01"):
    return f"{ts(at)} LOGIN_SUCCESS user={user} ip={src} host={host} dst={WEB}"


# ------------------------------------------------------------------ failed then successful login


def test_login_rule_fires_on_failures_followed_by_success(make_event):
    directory = HostDirectory()
    events = make_event.many([*_failures(14), _success(1)])
    [detection] = _run(FailedThenSuccessfulLogin(directory), directory, events)

    assert detection.attributes["failed_count"] == "14"
    assert detection.attributes["success_event_id"] == events[-1].event_id
    assert detection.event_ids == tuple(e.event_id for e in events)
    assert {t.technique_id for t in detection.techniques} == {"T1110", "T1078"}
    assert {e.key for e in detection.entities} >= {
        "user:admin",
        f"ip:{ATTACKER}",
        "host:srv-web-01",
    }


def test_login_rule_uses_event_count(make_event):
    directory = HostDirectory()
    events = make_event.many(
        [
            f"{ts(0)} FAILED_LOGIN user=admin ip={ATTACKER} count=12",
            f"{ts(5)} LOGIN_SUCCESS user=admin ip={ATTACKER}",
        ]
    )
    [detection] = _run(FailedThenSuccessfulLogin(directory), directory, events)
    assert detection.attributes["failed_count"] == "12"


def test_login_rule_ignores_failures_without_success(make_event):
    directory = HostDirectory()
    assert (
        _run(FailedThenSuccessfulLogin(directory), directory, make_event.many(_failures(20))) == []
    )


def test_login_rule_ignores_too_few_failures(make_event):
    directory = HostDirectory()
    events = make_event.many([*_failures(2), _success(1)])
    assert _run(FailedThenSuccessfulLogin(directory), directory, events) == []


def test_login_rule_ignores_failures_outside_window(make_event):
    directory = HostDirectory()
    events = make_event.many([*_failures(5), _success(30)])
    assert _run(FailedThenSuccessfulLogin(directory), directory, events) == []


def test_login_rule_does_not_join_different_sources_or_hosts(make_event):
    directory = HostDirectory()
    events = make_event.many(
        [
            *_failures(5, src="203.0.113.9"),
            _success(1),
            *_failures(5, start=2),
            _success(3, host="srv-db-01"),
        ]
    )
    assert _run(FailedThenSuccessfulLogin(directory), directory, events) == []


# ------------------------------------------------------------------ first-seen destination


def _outbound(at, dst, port=443, src=WEB, host="srv-web-01"):
    return f"{ts(at)} OUTBOUND_CONNECTION src={src} dst={dst} port={port} protocol=TCP host={host}"


def test_first_seen_rule_fires_after_login(make_event):
    directory = HostDirectory()
    detector = FirstSeenDestinationAfterLogin(directory, learning_minutes=30)
    events = make_event.many(
        [
            _outbound(0, "151.101.1.69"),
            _outbound(35, "151.101.1.69"),
            _success(40),
            _outbound(45, C2, 4444),
        ]
    )
    [detection] = _run(detector, directory, events)

    assert detection.attributes["destination_ip"] == C2
    assert detection.event_ids == (events[2].event_id, events[3].event_id)
    assert {t.technique_id for t in detection.techniques} == {"T1071", "T1571"}


def test_first_seen_rule_is_quiet_during_learning(make_event):
    directory = HostDirectory()
    detector = FirstSeenDestinationAfterLogin(directory, learning_minutes=30)
    events = make_event.many([_outbound(0, "151.101.1.69"), _success(5), _outbound(10, C2, 4444)])
    assert _run(detector, directory, events) == []


def test_first_seen_rule_ignores_known_destinations_and_no_login(make_event):
    directory = HostDirectory()
    detector = FirstSeenDestinationAfterLogin(directory, learning_minutes=30)
    events = make_event.many(
        [
            _outbound(0, C2, 4444),
            _success(40),
            _outbound(45, C2, 4444),  # already in the baseline
            _outbound(200, "140.82.112.3"),  # new, but no login in the last hour
        ]
    )
    assert _run(detector, directory, events) == []


def test_first_seen_rule_ignores_internal_destinations(make_event):
    directory = HostDirectory()
    detector = FirstSeenDestinationAfterLogin(directory, learning_minutes=0)
    events = make_event.many([_success(0), _outbound(1, "10.0.0.20", 5432)])
    assert _run(detector, directory, events) == []


# ------------------------------------------------------------------ beacon periodicity


def test_beacon_detector_fires_on_regular_intervals(make_event):
    directory = HostDirectory()
    jitter = [0, 4, -3, 2, -5, 1, 3]
    events = make_event.many([_outbound(i * 5 + j / 60, C2, 4444) for i, j in enumerate(jitter)])
    detections = _run(BeaconPeriodicity(directory), directory, events)

    assert len(detections) == 1  # alerts once per channel
    assert float(detections[0].attributes["coefficient_of_variation"]) <= 0.15
    assert detections[0].event_ids == tuple(e.event_id for e in events[:6])


def test_beacon_detector_ignores_irregular_traffic(make_event):
    directory = HostDirectory()
    minutes = [0, 1, 9, 10.5, 30, 31, 55, 70]
    events = make_event.many([_outbound(m, C2, 4444) for m in minutes])
    assert _run(BeaconPeriodicity(directory), directory, events) == []


def test_beacon_detector_ignores_blocked_and_internal_traffic(make_event):
    directory = HostDirectory()
    lines = [
        f"{ts(i * 5)} FIREWALL_BLOCK src={WEB} dst={C2} port=4444 protocol=TCP host=srv-web-01"
        for i in range(8)
    ] + [_outbound(i * 5, "10.0.0.20", 5432) for i in range(8)]
    assert _run(BeaconPeriodicity(directory), directory, make_event.many(lines)) == []


# ------------------------------------------------------------------ external sensor alerts


def test_external_alert_is_recorded_with_its_event(make_event):
    directory = HostDirectory()
    event = make_event(f"{ts(0)} IDS_ALERT type=brute_force severity=high src={ATTACKER}")
    [detection] = _run(ExternalAlert(directory), directory, [event])

    assert detection.event_ids == (event.event_id,)
    assert [t.technique_id for t in detection.techniques] == ["T1110"]
    assert "not independently confirmed" in detection.description


def test_external_alert_ignores_other_events(make_event):
    directory = HostDirectory()
    assert _run(ExternalAlert(directory), directory, make_event.many(_failures(3))) == []


def test_default_detector_set():
    ids = [d.detector_id for d in default_detectors(HostDirectory())]
    assert ids == [
        "auth.failed_then_successful_login",
        "net.first_seen_destination_after_login",
        "net.beacon_periodicity",
        "ext.sensor_alert",
    ]
