"""Entities (users, hosts, IP addresses) and entity resolution.

Entity resolution maps an internal IP address to the host that owns it, learned only from events
that name both (for example ``host=srv-web-01 src=10.0.0.12``). Correlation and the evidence graph
then treat "10.0.0.12" and "srv-web-01" as the same host.
"""

from __future__ import annotations

import ipaddress
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from argos_core.events import Event


class EntityKind(StrEnum):
    USER = "user"
    HOST = "host"
    IP = "ip"


class EntityRef(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", json_schema_serialization_defaults_required=True
    )

    kind: EntityKind
    value: str

    @property
    def key(self) -> str:
        return f"{self.kind.value}:{self.value}"


def is_public_ip(value: str | None) -> bool:
    """True for globally routable addresses. Invalid strings are not public IPs."""
    if not value:
        return False
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


class HostDirectory:
    """Learns IP -> hostname bindings from events that state both."""

    def __init__(self) -> None:
        self._ip_to_host: dict[str, str] = {}

    def learn(self, event: Event) -> None:
        host = event.host
        src = event.src_endpoint.ip if event.src_endpoint else None
        if host and src and not is_public_ip(src):
            self._ip_to_host.setdefault(src, host)
        dst = event.dst_endpoint
        if dst and dst.ip and dst.hostname and not is_public_ip(dst.ip):
            self._ip_to_host.setdefault(dst.ip, dst.hostname)

    def host_for_ip(self, ip: str | None) -> str | None:
        return self._ip_to_host.get(ip) if ip else None

    def resolve_ip(self, ip: str) -> EntityRef:
        host = self._ip_to_host.get(ip)
        if host:
            return EntityRef(kind=EntityKind.HOST, value=host)
        return EntityRef(kind=EntityKind.IP, value=ip)

    def event_host(self, event: Event) -> str | None:
        """Host the event happened on: device hostname, else the resolved source IP."""
        if event.host:
            return event.host
        if event.src_endpoint and event.src_endpoint.ip:
            return self.host_for_ip(event.src_endpoint.ip)
        return None

    def target_host(self, event: Event) -> str | None:
        """Hostname targeted by an event (for logins: the destination host), if known.

        Returns ``None`` both when no target was recorded and when only an unbound IP was. Use
        ``target_entity`` wherever target identity matters: it keeps those two cases apart.
        """
        dst = event.dst_endpoint
        if dst and dst.hostname:
            return dst.hostname
        if dst and dst.ip:
            return self.host_for_ip(dst.ip)
        return None

    def target_entity(self, event: Event) -> EntityRef | None:
        """Canonical identity of the event's target: the hostname, else the destination IP
        resolved to its host where a binding is known, else the IP itself. ``None`` only when
        the event records no target at all."""
        dst = event.dst_endpoint
        if dst and dst.hostname:
            return EntityRef(kind=EntityKind.HOST, value=dst.hostname)
        if dst and dst.ip:
            return self.resolve_ip(dst.ip)
        return None

    def origin_entity(self, event: Event) -> EntityRef | None:
        """Canonical identity of the machine an event came from: the device hostname, else the
        source IP resolved to its host where a binding is known, else the IP itself."""
        if event.host:
            return EntityRef(kind=EntityKind.HOST, value=event.host)
        if event.src_endpoint and event.src_endpoint.ip:
            return self.resolve_ip(event.src_endpoint.ip)
        return None


def event_entities(event: Event, directory: HostDirectory) -> list[tuple[str, EntityRef]]:
    """(role, entity) pairs for an event, with internal IPs resolved to hosts where known."""
    found: list[tuple[str, EntityRef]] = []
    if event.actor.user:
        found.append(("actor", EntityRef(kind=EntityKind.USER, value=event.actor.user)))
    if event.host:
        found.append(("device", EntityRef(kind=EntityKind.HOST, value=event.host)))
    for role, endpoint in (("source", event.src_endpoint), ("destination", event.dst_endpoint)):
        if endpoint is None:
            continue
        if endpoint.hostname:
            found.append((role, EntityRef(kind=EntityKind.HOST, value=endpoint.hostname)))
        elif endpoint.ip:
            found.append((role, directory.resolve_ip(endpoint.ip)))
    unique: dict[tuple[str, str], tuple[str, EntityRef]] = {}
    for role, ref in found:
        unique.setdefault((role, ref.key), (role, ref))
    return list(unique.values())
