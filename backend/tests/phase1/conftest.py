"""Fixtures for the Phase 1 vertical slice (simulator, detection, investigation, API)."""

from collections.abc import Callable
from datetime import datetime

import pytest
from argos_core.entities import HostDirectory
from argos_core.events import Event
from argos_core.ports import InMemoryAuditLog, InMemoryEventStore
from argos_ingestion.normalize import parse_line
from argos_investigation.workflow import Investigator


class EventFactory:
    """Builds events from v1 key=value lines with unique positions, like a real source."""

    def __init__(self) -> None:
        self.position = 0

    def __call__(self, line: str) -> Event:
        self.position += 1
        event, reason = parse_line(
            line, source="test", source_type="v1_keyvalue", position=str(self.position)
        )
        assert event is not None, reason
        return event

    def many(self, lines: list[str]) -> list[Event]:
        return [self(line) for line in lines]


@pytest.fixture
def make_event() -> EventFactory:
    return EventFactory()


def ts(minute: float, base_hour: int = 9) -> str:
    """'2026-06-28 HH:MM:SS' for a minute offset from base_hour:00."""
    total = int(minute * 60)
    hours, rest = divmod(total, 3600)
    return f"2026-06-28 {base_hour + hours:02d}:{rest // 60:02d}:{rest % 60:02d}"


@pytest.fixture
def investigator_factory() -> Callable[[list[Event]], tuple[Investigator, HostDirectory]]:
    def build(events: list[Event]) -> tuple[Investigator, HostDirectory]:
        store = InMemoryEventStore()
        directory = HostDirectory()
        for event in events:
            store.add(event)
            directory.learn(event)
        return (
            Investigator(events=store, directory=directory, audit=InMemoryAuditLog()),
            directory,
        )

    return build


@pytest.fixture
def platform():
    from argos_api.platform import Platform

    return Platform()


@pytest.fixture
def attack(platform):
    platform.run_scenario("brute_force_c2")
    return platform


NOW = datetime(2026, 6, 28, 12, 0)
