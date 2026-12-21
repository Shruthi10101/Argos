from datetime import UTC, datetime, timedelta

from argos_core.detections import Detection
from argos_core.entities import EntityKind, EntityRef
from argos_detection.correlation import Correlator

T0 = datetime(2026, 6, 28, 9, 0, tzinfo=UTC)


def _detection(name, minutes, *entities):
    return Detection(
        detection_id=name,
        detector_id="test",
        detector_version="1",
        title=name,
        description=name,
        time=T0 + timedelta(minutes=minutes),
        first_time=T0 + timedelta(minutes=minutes),
        event_ids=(f"event-{name}",),
        entities=tuple(EntityRef(kind=k, value=v) for k, v in entities),
        score=0.5,
    )


def test_shared_entity_within_window_joins_incident():
    correlator = Correlator(window_minutes=120)
    first = correlator.add(
        _detection("a", 0, (EntityKind.USER, "admin"), (EntityKind.IP, "1.2.3.4"))
    )
    second = correlator.add(_detection("b", 30, (EntityKind.IP, "1.2.3.4")))

    assert first.created and not second.created
    assert second.incident.incident_id == first.incident.incident_id
    assert second.incident.detection_ids == ["a", "b"]
    assert second.incident.event_ids == ["event-a", "event-b"]


def test_no_shared_entity_opens_new_incident():
    correlator = Correlator()
    correlator.add(_detection("a", 0, (EntityKind.USER, "admin")))
    assert correlator.add(_detection("b", 5, (EntityKind.USER, "alice"))).created


def test_shared_entity_outside_window_opens_new_incident():
    correlator = Correlator(window_minutes=120)
    correlator.add(_detection("a", 0, (EntityKind.USER, "admin")))
    assert correlator.add(_detection("b", 121, (EntityKind.USER, "admin"))).created


def test_correlation_is_idempotent_for_a_replayed_detection():
    correlator = Correlator()
    detection = _detection("a", 0, (EntityKind.USER, "admin"))
    correlator.add(detection)
    again = correlator.add(detection)

    assert not again.created
    assert again.incident.detection_ids == ["a"]
    assert len(correlator.incidents) == 1
