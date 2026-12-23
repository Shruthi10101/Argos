"""Adapter for LANL "Comprehensive, Multi-Source Cyber-Security Events" authentication records.

Telemetry only. This module never reads red-team or any other label file: labels belong to the
evaluation package (``argos_evaluation.public``) and never enter ingestion.

No LANL data ships with Argos and none is downloaded here; tests use small synthetic files. The
mapping follows the dataset's published format (one comma-separated record per line), reconciled
with the independent reviewer's adapter specification (implementation guidance §2.2, §2.4):

    time, source user@domain, destination user@domain, source computer, destination computer,
    authentication type, logon type, authentication orientation, Success | Fail

* ``time`` is an integer number of seconds from the dataset's own epoch; events are placed at
  ``origin + time`` with an explicit, recorded ``origin`` (the dataset gives no wall-clock time).
* ``actor.user`` is the destination account (the account being authenticated), kept complete
  and domain-qualified (``U7@DOM1``), so accounts of different domains never merge. The source
  account, authentication type and logon type have no canonical field and stay in
  ``metadata.original``.
* ``activity`` is ``logon`` only for orientation ``LogOn``. Other orientations keep their own
  lower-case name (``logoff``, ``tgs``, ``tgt``, ``authmap``; ``unknown`` for ``?``), so a logoff
  or ticket request is never turned into a logon, and logon detectors (which select
  ``activity == "logon"``) leave them out.
* ``status`` is ``success``; ``failure`` for ``Fail`` (the token the published archive uses) or
  ``Failure``; or ``unknown`` for ``?``. Any other result is refused.
* ``device`` is left unset: production's ``HostDirectory`` binds an event's private source IP to
  its ``device`` host, so naming the destination computer there would bind the source computer's
  projected address to the wrong host.
* Computers stay **native hostnames** (anonymised names such as ``C1234``) in
  ``src_endpoint.hostname`` and ``dst_endpoint.hostname``. No IP address is invented.
* ``?`` means unknown and becomes ``None``.
* Optional, off by default: ``project_addresses=True`` also writes a private address for each
  computer, for detectors that key on IPs (``AddressProjection``). The mapping is one-to-one
  (collisions are resolved, never shared), deterministic for one replay, independent of labels,
  and recorded by digest. It changes what detectors see, so a benchmark may enable it only with
  the owner's approval. Native hostnames are the primary mode; projection is a separately
  reported compatibility experiment. A projected address is private and is never evidence of
  external network origin.
* Each line is its own event (ID from file and line), so genuine repeated authentications,
  even identical lines, are kept as separate events.

Resource controls: input is read line by line (never whole files), lines over ``MAX_LINE_BYTES``
and malformed records are skipped with a reason, and ``max_records`` bounds one call.
"""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta

from argos_core.events import (
    Actor,
    Endpoint,
    Event,
    EventClass,
    Metadata,
    Status,
    event_id_for,
)

SOURCE = "lanl-auth"
SOURCE_TYPE = "lanl_auth_csv"
ADAPTER_VERSION = "3"  # 3: "Fail" is a failure; 2: full identities, orientation activity
PROJECTION_VERSION = "sha256-probe-1"
MAX_LINE_BYTES = 512
FIELDS = 9
UNKNOWN = "?"
PROJECTION_NETWORK = ipaddress.ip_network("10.128.0.0/9")  # private; never routed
_RESULTS = {
    "success": Status.SUCCESS,
    "fail": Status.FAILURE,  # the archive's own token
    "failure": Status.FAILURE,
    UNKNOWN: Status.UNKNOWN,
}
LOGON = "logon"


class LanlRecordError(ValueError):
    """One input line is not a well-formed authentication record."""


@dataclass(frozen=True)
class AuthRecord:
    time: int
    source_user: str | None
    destination_user: str | None
    source_computer: str | None
    destination_computer: str | None
    auth_type: str | None
    logon_type: str | None
    orientation: str | None
    status: Status


@dataclass(frozen=True)
class Skipped:
    line_number: int
    reason: str


def _value(text: str) -> str | None:
    text = text.strip()
    return None if text in ("", UNKNOWN) else text


def parse_record(line: str) -> AuthRecord:
    if len(line.encode("utf-8")) > MAX_LINE_BYTES:
        raise LanlRecordError("line too long")
    parts = line.rstrip("\r\n").split(",")
    if len(parts) != FIELDS:
        raise LanlRecordError(f"expected {FIELDS} fields, found {len(parts)}")
    try:
        seconds = int(parts[0])
    except ValueError as exc:
        raise LanlRecordError("time is not an integer") from exc
    if seconds < 0:
        raise LanlRecordError("time is negative")
    status = _RESULTS.get(parts[8].strip().lower())
    if status is None:
        raise LanlRecordError("result is not Success, Fail, Failure or ?")
    return AuthRecord(
        time=seconds,
        source_user=_value(parts[1]),
        destination_user=_value(parts[2]),
        source_computer=_value(parts[3]),
        destination_computer=_value(parts[4]),
        auth_type=_value(parts[5]),
        logon_type=_value(parts[6]),
        orientation=_value(parts[7]),
        status=status,
    )


def activity_for(orientation: str | None) -> str:
    """``logon`` for ``LogOn``; any other orientation keeps its own name."""
    if orientation is None:
        return "unknown"
    return LOGON if orientation.lower() == LOGON else orientation.lower()


def project_address(hostname: str, attempt: int = 0) -> str:
    """Candidate private IPv4 address for a native hostname (SHA-256 based, inside
    ``PROJECTION_NETWORK``). ``attempt`` > 0 gives the next candidate after a collision."""
    text = hostname if attempt == 0 else f"{hostname}#{attempt}"
    digest = int.from_bytes(hashlib.sha256(text.encode("utf-8")).digest()[:4], "big")
    offset = digest % (PROJECTION_NETWORK.num_addresses - 2) + 1  # skip network and broadcast
    return str(PROJECTION_NETWORK.network_address + offset)


class AddressProjection:
    """One-to-one hostname -> private address mapping for one replay.

    A hostname takes its first free candidate (``project_address``), so two hostnames never
    share an address. Assignment depends only on hostnames and the order they first appear, never
    on labels; replay the whole file once so the mapping is the same for every period."""

    def __init__(self) -> None:
        self._by_host: dict[str, str] = {}
        self._taken: set[str] = set()
        self.collisions_resolved = 0

    def address(self, hostname: str) -> str:
        found = self._by_host.get(hostname)
        if found is not None:
            return found
        attempt = 0
        candidate = project_address(hostname)
        while candidate in self._taken:
            attempt += 1
            candidate = project_address(hostname, attempt)
        self.collisions_resolved += attempt > 0
        self._by_host[hostname] = candidate
        self._taken.add(candidate)
        return candidate

    def mapping_sha256(self) -> str:
        """Digest of the mapping (sorted ``hostname=address`` lines), for provenance."""
        lines = "".join(f"{h}={a}\n" for h, a in sorted(self._by_host.items()))
        return hashlib.sha256(lines.encode("utf-8")).hexdigest()

    def __len__(self) -> int:
        return len(self._by_host)


def _endpoint(hostname: str | None, projection: AddressProjection | None) -> Endpoint | None:
    if hostname is None:
        return None
    return Endpoint(
        hostname=hostname, ip=projection.address(hostname) if projection is not None else None
    )


def to_event(
    record: AuthRecord,
    *,
    origin: datetime,
    position: str,
    original: str,
    project_addresses: bool = False,
    projection: AddressProjection | None = None,
) -> Event:
    if origin.tzinfo is None:
        raise ValueError("origin must be timezone-aware")
    if project_addresses and projection is None:
        projection = AddressProjection()
    if not project_addresses:
        projection = None
    return Event(
        event_id=event_id_for(SOURCE, position),
        time=origin + timedelta(seconds=record.time),
        class_name=EventClass.AUTHENTICATION,
        activity=activity_for(record.orientation),
        status=record.status,
        actor=Actor(user=record.destination_user),
        src_endpoint=_endpoint(record.source_computer, projection),
        dst_endpoint=_endpoint(record.destination_computer, projection),
        metadata=Metadata(
            source=SOURCE, source_type=SOURCE_TYPE, position=position, original=original
        ),
    )


def read_auth(
    lines: Iterable[str],
    *,
    origin: datetime,
    file_name: str = "auth.txt",
    max_records: int = 1_000_000,
    project_addresses: bool = False,
    skipped: list[Skipped] | None = None,
    projection: AddressProjection | None = None,
) -> Iterator[Event]:
    """Stream events from authentication lines. The position is ``file:line`` (1-based), so
    event IDs are stable across runs. Malformed lines are skipped and, if ``skipped`` is given,
    recorded there. Stops with an error once ``max_records`` events have been produced and more
    input remains. With ``project_addresses``, one ``projection`` serves the whole call (pass
    one in to read its digest afterwards)."""
    if max_records < 1:
        raise ValueError("max_records must be positive")
    if project_addresses and projection is None:
        projection = AddressProjection()
    produced = 0
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            record = parse_record(line)
        except LanlRecordError as exc:
            if skipped is not None:
                skipped.append(Skipped(number, str(exc)))
            continue
        if produced == max_records:
            raise LanlRecordError(f"more than {max_records} records; raise max_records")
        produced += 1
        yield to_event(
            record,
            origin=origin,
            position=f"{file_name}:{number}",
            original=line.rstrip("\r\n"),
            project_addresses=project_addresses,
            projection=projection,
        )
