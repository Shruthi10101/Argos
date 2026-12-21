"""Canonical security event (schema v1), inspired by OCSF.

We borrow OCSF's class / activity / status structure and its endpoint and actor naming, and keep
only the fields that detectors, investigations and the UI use (docs/ARCHITECTURE.md §6.1).

Ground-truth labels are never part of an Event. Simulators keep them in a separate structure that
only tests and the evaluation harness read.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION: Literal[1] = 1

# Fixed namespace so that event IDs are stable across processes and machines.
EVENT_NAMESPACE = uuid.UUID("5d0f7a1e-3c52-4c1b-9f43-6a0b7f2e9c11")


class EventClass(StrEnum):
    AUTHENTICATION = "authentication"
    NETWORK_ACTIVITY = "network_activity"
    DNS_ACTIVITY = "dns_activity"
    FILE_ACTIVITY = "file_activity"
    PROCESS_ACTIVITY = "process_activity"
    DEVICE_ACTIVITY = "device_activity"
    DETECTION_FINDING = "detection_finding"


class Status(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class _Frozen(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )


class Actor(_Frozen):
    user: str | None = None


class Endpoint(_Frozen):
    ip: str | None = None
    hostname: str | None = None
    port: int | None = Field(default=None, ge=0, le=65535)


class Device(_Frozen):
    hostname: str | None = None


class FileInfo(_Frozen):
    path: str
    size: int | None = Field(default=None, ge=0)


class ProcessInfo(_Frozen):
    name: str
    pid: int | None = None
    parent: str | None = None


class DnsInfo(_Frozen):
    query: str


class Finding(_Frozen):
    """A third-party alert carried as an event (for example an IDS alert)."""

    type: str


class Metadata(_Frozen):
    source: str
    source_type: str
    position: str
    original: str


class Event(_Frozen):
    event_id: str
    schema_version: Literal[1] = SCHEMA_VERSION
    time: datetime
    observed_time: datetime | None = None
    class_name: EventClass
    activity: str
    status: Status = Status.UNKNOWN
    severity_id: int = Field(default=1, ge=0, le=6)
    count: int = Field(default=1, ge=1)
    actor: Actor = Actor()
    src_endpoint: Endpoint | None = None
    dst_endpoint: Endpoint | None = None
    device: Device | None = None
    file: FileInfo | None = None
    process: ProcessInfo | None = None
    dns: DnsInfo | None = None
    finding: Finding | None = None
    metadata: Metadata

    @field_validator("time", "observed_time")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("event times must be timezone-aware")
        return value.astimezone(UTC)

    @property
    def host(self) -> str | None:
        """The host this event happened on, if known (hostname preferred)."""
        if self.device and self.device.hostname:
            return self.device.hostname
        return None


def event_id_for(source: str, position: str) -> str:
    """Deterministic event ID from the source and the source-native position."""
    return str(uuid.uuid5(EVENT_NAMESPACE, f"{source}|{position}"))


def canonical_json(event: Event) -> str:
    """Stable, byte-identical serialisation used for hashing and determinism tests."""
    return json.dumps(event.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))


def stream_digest(events: list[Event]) -> str:
    """SHA-256 over the canonical serialisation of an ordered event stream."""
    digest = hashlib.sha256()
    for event in events:
        digest.update(canonical_json(event).encode())
        digest.update(b"\n")
    return digest.hexdigest()
