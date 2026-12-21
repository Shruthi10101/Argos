from datetime import UTC, datetime

import pytest
from argos_core.events import Event, EventClass, Status, canonical_json, event_id_for
from argos_ingestion.normalize import SUPPORTED_EVENT_TYPES, normalize_text
from pydantic import ValidationError

from tests.conftest import SAMPLE_DIR


@pytest.mark.parametrize("sample", sorted(p.name for p in SAMPLE_DIR.glob("*.txt")))
def test_every_v1_sample_normalizes_completely(sample):
    result = normalize_text((SAMPLE_DIR / sample).read_text())

    assert len(result.events) == 6
    assert result.skipped == []
    assert all(e.time.tzinfo is not None for e in result.events)


def test_event_ids_derive_from_source_position():
    text = "2026-06-28 02:14:22 FAILED_LOGIN user=admin ip=185.220.101.45 count=12"
    first, second = normalize_text(text).events, normalize_text(text).events

    assert first[0].event_id == second[0].event_id
    assert first[0].event_id == event_id_for("adhoc", first[0].metadata.position)
    assert normalize_text(text + "\n" + text).events[1].event_id != first[0].event_id


def test_failed_login_maps_to_authentication_failure():
    event = normalize_text(
        "2026-06-28 02:14:22 FAILED_LOGIN user=admin ip=185.220.101.45 count=12"
    ).events[0]

    assert event.class_name is EventClass.AUTHENTICATION
    assert event.status is Status.FAILURE
    assert event.actor.user == "admin"
    assert event.src_endpoint is not None and event.src_endpoint.ip == "185.220.101.45"
    assert event.count == 12


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("no timestamp here", "timestamp"),
        ("2026-06-28 02:14:22 WEIRD user=x", "unsupported"),
        ("2026-13-45 02:14:22 FAILED_LOGIN user=x", "timestamp"),
        ("2026-06-28 02:14:22 OUTBOUND_CONNECTION src=10.0.0.1 dst=1.1.1.1 port=99999", "invalid"),
    ],
)
def test_malformed_lines_are_skipped_with_a_reason(line, reason):
    result = normalize_text(line)

    assert result.events == []
    assert len(result.skipped) == 1
    assert reason in result.skipped[0].reason.lower()


def test_event_schema_rejects_unknown_fields_and_is_frozen():
    event = normalize_text("2026-06-28 02:14:22 LOGIN_SUCCESS user=a ip=10.0.0.1").events[0]
    data = event.model_dump()
    data["label"] = "malicious"

    with pytest.raises(ValidationError):
        Event.model_validate(data)
    with pytest.raises(ValidationError):
        event.status = Status.FAILURE  # type: ignore[misc]


def test_event_times_must_be_timezone_aware():
    data = normalize_text("2026-06-28 02:14:22 LOGIN_SUCCESS user=a").events[0].model_dump()
    data["time"] = datetime(2026, 6, 28, 2, 14, 22)  # naive

    with pytest.raises(ValidationError):
        Event.model_validate(data)
    data["time"] = datetime(2026, 6, 28, 2, 14, 22, tzinfo=UTC)
    assert Event.model_validate(data)


def test_canonical_json_is_stable():
    event = normalize_text("2026-06-28 02:14:22 LOGIN_SUCCESS user=a").events[0]
    assert canonical_json(event) == canonical_json(Event.model_validate(event.model_dump()))


def test_supported_types_cover_all_v1_sample_types():
    types = {
        line.split()[2]
        for path in SAMPLE_DIR.glob("*.txt")
        for line in path.read_text().splitlines()
        if line.strip()
    }
    assert types <= set(SUPPORTED_EVENT_TYPES)
