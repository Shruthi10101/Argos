"""Normaliser for the v1 ``TIMESTAMP EVENT_TYPE key=value ...`` log format.

Both ``/analyze`` (pasted logs) and the simulator go through this one code path, so the simulator
exercises exactly the parser that ad-hoc analysis uses.

Unknown event types and malformed lines are not guessed at: they are reported as skipped, with
their line number and a reason.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from argos_core.events import (
    Actor,
    Device,
    DnsInfo,
    Endpoint,
    Event,
    EventClass,
    FileInfo,
    Finding,
    Metadata,
    ProcessInfo,
    Status,
    event_id_for,
)

_LINE = re.compile(
    r"^\s*(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<kind>[A-Za-z_]+)(?P<rest>.*)$"
)
_FIELD = re.compile(r"([A-Za-z_][\w.-]*)=(\S+)")
_SEVERITY = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
MAX_COUNT = 10_000


@dataclass(frozen=True)
class SkippedLine:
    line_number: int
    reason: str


@dataclass
class NormalizationResult:
    events: list[Event] = field(default_factory=list)
    skipped: list[SkippedLine] = field(default_factory=list)


def _parse_time(raw: str) -> datetime:
    value = datetime.fromisoformat(raw.replace(" ", "T", 1).replace("Z", "+00:00"))
    # v1 logs carry no zone; they are interpreted as UTC. Converting here (rather than in the
    # Event model) makes an offset that pushes the instant out of range a timestamp error.
    return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)


def _endpoint(
    value: str | None, port: str | None = None, hostname: str | None = None
) -> Endpoint | None:
    """Build an endpoint, treating values that are not valid IP addresses as hostnames."""
    ip: str | None = None
    if value:
        try:
            ip = str(ipaddress.ip_address(value))
        except ValueError:
            hostname = hostname or value
    port_number = int(port) if port and port.isdigit() else None
    if ip is None and hostname is None and port_number is None:
        return None
    return Endpoint(ip=ip, hostname=hostname, port=port_number)


def _device(fields: dict[str, str]) -> Device | None:
    host = fields.get("host")
    return Device(hostname=host) if host else None


Builder = Callable[[dict[str, str]], dict[str, object]]


def _auth(status: Status, activity: str = "logon") -> Builder:
    def build(f: dict[str, str]) -> dict[str, object]:
        return {
            "class_name": EventClass.AUTHENTICATION,
            "activity": activity,
            "status": status,
            "actor": Actor(user=f.get("user")),
            "src_endpoint": _endpoint(f.get("ip") or f.get("src")),
            "dst_endpoint": _endpoint(f.get("dst"), f.get("port"), hostname=f.get("host")),
            "count": min(int(f["count"]), MAX_COUNT) if f.get("count", "").isdigit() else 1,
        }

    return build


def _network(activity: str, status: Status) -> Builder:
    def build(f: dict[str, str]) -> dict[str, object]:
        return {
            "class_name": EventClass.NETWORK_ACTIVITY,
            "activity": activity,
            "status": status,
            "src_endpoint": _endpoint(f.get("src")),
            "dst_endpoint": _endpoint(f.get("dst"), f.get("port")),
            "device": _device(f),
        }

    return build


def _file(f: dict[str, str]) -> dict[str, object]:
    return {
        "class_name": EventClass.FILE_ACTIVITY,
        "activity": f.get("action", "access"),
        "status": Status.SUCCESS,
        "actor": Actor(user=f.get("user")),
        "file": FileInfo(path=f.get("file", "<unknown>")),
        "device": _device(f),
    }


def _ids_alert(f: dict[str, str]) -> dict[str, object]:
    host = f.get("host")
    return {
        "class_name": EventClass.DETECTION_FINDING,
        "activity": "alert",
        "status": Status.UNKNOWN,
        "severity_id": _SEVERITY.get(f.get("severity", "").lower(), 1),
        "finding": Finding(type=f.get("type", "unknown")),
        "src_endpoint": _endpoint(f.get("src")),
        "device": Device(hostname=host) if host else None,
    }


_BUILDERS: dict[str, Builder] = {
    "FAILED_LOGIN": _auth(Status.FAILURE),
    "LOGIN_SUCCESS": _auth(Status.SUCCESS),
    "LOGOUT": _auth(Status.SUCCESS, activity="logoff"),
    "OUTBOUND_CONNECTION": _network("connect", Status.SUCCESS),
    "FIREWALL_BLOCK": _network("refuse", Status.FAILURE),
    "FILE_ACCESS": _file,
    "IDS_ALERT": _ids_alert,
    "DNS_QUERY": lambda f: {
        "class_name": EventClass.DNS_ACTIVITY,
        "activity": "query",
        "status": Status.SUCCESS,
        "dns": DnsInfo(query=f.get("domain", "<unknown>")),
        "device": _device(f),
    },
    "PROCESS_START": lambda f: {
        "class_name": EventClass.PROCESS_ACTIVITY,
        "activity": "launch",
        "status": Status.SUCCESS,
        "actor": Actor(user=f.get("user")),
        "process": ProcessInfo(name=f.get("process", "<unknown>")),
        "device": _device(f),
    },
    "USB_DEVICE": lambda f: {
        "class_name": EventClass.DEVICE_ACTIVITY,
        "activity": f.get("action", "mount"),
        "status": Status.SUCCESS,
        "actor": Actor(user=f.get("user")),
        "device": _device(f),
    },
    "DATA_TRANSFER": lambda f: {
        "class_name": EventClass.FILE_ACTIVITY,
        "activity": "transfer",
        "status": Status.SUCCESS,
        "actor": Actor(user=f.get("user")),
        "file": FileInfo(path=f"<transfer to {f.get('destination', 'unknown')}>"),
        "device": _device(f),
    },
}

SUPPORTED_EVENT_TYPES = tuple(sorted(_BUILDERS))


def parse_line(
    line: str, *, source: str, source_type: str, position: str
) -> tuple[Event | None, str | None]:
    """Parse one line. Returns (event, None) or (None, reason it was skipped)."""
    match = _LINE.match(line)
    if not match:
        return None, "no leading timestamp"
    kind = match["kind"].upper()
    builder = _BUILDERS.get(kind)
    if builder is None:
        return None, f"unsupported event type {kind}"
    try:
        time = _parse_time(match["ts"])
    except (ValueError, OverflowError):  # OverflowError: offset pushes UTC out of range
        return None, "invalid timestamp"
    fields = {k.lower(): v for k, v in _FIELD.findall(match["rest"])}
    try:
        attributes = builder(fields)
        event = Event(
            event_id=event_id_for(source, position),
            time=time,
            metadata=Metadata(
                source=source, source_type=source_type, position=position, original=line.strip()
            ),
            **attributes,
        )
    except (ValueError, OverflowError) as exc:  # pydantic.ValidationError is a ValueError
        return None, f"invalid field values ({type(exc).__name__})"
    return event, None


def normalize_text(text: str, *, source: str = "adhoc") -> NormalizationResult:
    """Normalise pasted v1 logs. Event IDs depend only on the text, so results are repeatable."""
    digest = hashlib.sha256(text.encode()).hexdigest()[:16]
    result = NormalizationResult()
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        event, reason = parse_line(
            line, source=source, source_type="v1_keyvalue", position=f"{digest}:{number}"
        )
        if event is not None:
            result.events.append(event)
        else:
            result.skipped.append(SkippedLine(line_number=number, reason=reason or "unknown"))
    return result
