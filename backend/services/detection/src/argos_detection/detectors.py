"""Streaming detectors. Each consumes events in time order and emits evidence-backed Detections.

Thresholds are fixed constants chosen by hand for the Phase 1 development scenarios. They are not
tuned or validated on held-out data yet; Phase 2 measures them (docs/ROADMAP.md).

ATT&CK techniques attached to detections are *candidates* for the analyst, not confirmations.
"""

from __future__ import annotations

import statistics
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from argos_core.detections import Detection, Technique, detection_id_for
from argos_core.entities import EntityKind, EntityRef, HostDirectory, is_public_ip
from argos_core.events import Event, EventClass, Status

T1110 = Technique(technique_id="T1110", name="Brute Force", tactic="Credential Access")
T1078 = Technique(technique_id="T1078", name="Valid Accounts", tactic="Initial Access")
T1071 = Technique(
    technique_id="T1071", name="Application Layer Protocol", tactic="Command and Control"
)
T1571 = Technique(technique_id="T1571", name="Non-Standard Port", tactic="Command and Control")
STANDARD_PORTS = frozenset({53, 80, 123, 443})


class Detector(Protocol):
    detector_id: str
    version: str

    def process(self, event: Event) -> list[Detection]: ...


def _detection(
    detector: Detector,
    *,
    title: str,
    description: str,
    events: list[Event],
    entities: list[EntityRef],
    score: float,
    techniques: tuple[Technique, ...],
    attributes: dict[str, str],
) -> Detection:
    event_ids = tuple(e.event_id for e in events)
    unique_entities = tuple(dict.fromkeys(entities))
    return Detection(
        detection_id=detection_id_for(detector.detector_id, event_ids),
        detector_id=detector.detector_id,
        detector_version=detector.version,
        title=title,
        description=description,
        time=max(e.time for e in events),
        first_time=min(e.time for e in events),
        event_ids=event_ids,
        entities=unique_entities,
        score=round(min(1.0, max(0.0, score)), 3),
        techniques=techniques,
        attributes=attributes,
    )


def _total(events: list[Event]) -> int:
    return sum(e.count for e in events)


class FailedThenSuccessfulLogin:
    """Rule: at least ``min_failures`` failed logins for one user from one source to one target
    within ``window``, followed by a successful login with the same user, source and target.
    (A success on a different target does not answer failures on this one.)

    Target identity is canonical (``HostDirectory.target_entity``): a hostname, else the
    destination IP resolved to its host where known, else the IP itself. Logins that record no
    target at all only pair with other logins that record none.

    Deliberately sensitive (a few typos trigger it). Deciding whether it was an attack is the
    investigation's job, which is why benign look-alikes reach the hypothesis stage.
    """

    detector_id = "auth.failed_then_successful_login"
    version = "1"

    def __init__(
        self, directory: HostDirectory, *, min_failures: int = 3, window_minutes: int = 15
    ) -> None:
        self.directory = directory
        self.min_failures = min_failures
        self.window = timedelta(minutes=window_minutes)
        self._failures: dict[tuple[str, str, str], deque[Event]] = defaultdict(deque)

    def process(self, event: Event) -> list[Detection]:
        if event.class_name is not EventClass.AUTHENTICATION or event.activity != "logon":
            return []
        user = event.actor.user
        src = event.src_endpoint.ip if event.src_endpoint else None
        if not user or not src:
            return []
        host = self.directory.target_host(event)
        target = self.directory.target_entity(event)
        key = (user, src, target.key if target else "")
        failures = self._failures[key]
        while failures and event.time - failures[0].time > self.window:
            failures.popleft()
        if event.status is Status.FAILURE:
            failures.append(event)
            return []
        if event.status is not Status.SUCCESS or _total(list(failures)) < self.min_failures:
            failures.clear()
            return []
        evidence = [*failures, event]
        count = _total(list(failures))
        failures.clear()
        entities = [EntityRef(kind=EntityKind.USER, value=user), self.directory.resolve_ip(src)]
        if target:
            entities.append(target)
        where = f" to {target.value}" if target else " (target not recorded)"
        return [
            _detection(
                self,
                title=f"{count} failed logins then a successful login for {user}",
                description=(
                    f"{count} failed logins for {user} from {src} within "
                    f"{int(self.window.total_seconds() // 60)} minutes, followed by a successful "
                    f"login{where}."
                ),
                events=evidence,
                entities=entities,
                score=min(1.0, count / 20),
                techniques=(T1110, T1078),
                attributes={
                    "user": user,
                    "source_ip": src,
                    "target_host": host or "",
                    "target": target.key if target else "",
                    "failed_count": str(count),
                    "success_event_id": event.event_id,
                },
            )
        ]


class FirstSeenDestinationAfterLogin:
    """Rule: a host makes a successful outbound connection to a public IP it has never contacted
    before, within ``window`` after a successful login to that host.

    Each host's baseline is every destination it has successfully contacted so far. During a
    host's first ``learning_minutes`` of observed activity, destinations only build the baseline:
    "first-seen" is meaningless without history. Batch analysis of pasted logs has no history,
    so it runs with ``learning_minutes=0`` and the detection says no baseline was available.

    Hosts are compared by canonical identity (``HostDirectory.target_entity`` for the login,
    ``origin_entity`` for the connection), so an unbound internal IP still identifies its machine.
    If a login records no target at all (common in pasted v1 logs), the login is treated as
    possibly concerning any host, and the detection says so. This detector is deliberately
    sensitive; the investigation only counts the connection as follow-on activity when the login
    and the connection are tied to the same machine (argos_investigation.hypotheses).
    """

    detector_id = "net.first_seen_destination_after_login"
    version = "1"

    def __init__(
        self, directory: HostDirectory, *, window_minutes: int = 60, learning_minutes: int = 30
    ) -> None:
        self.directory = directory
        self.window = timedelta(minutes=window_minutes)
        self.learning = timedelta(minutes=learning_minutes)
        self._baseline: dict[str, set[str]] = defaultdict(set)
        self._first_observed: dict[str, datetime] = {}
        self._logins: deque[tuple[Event, str | None]] = deque()

    def process(self, event: Event) -> list[Detection]:
        if event.class_name is EventClass.AUTHENTICATION and event.status is Status.SUCCESS:
            if event.activity == "logon":
                login_target = self.directory.target_entity(event)
                self._logins.append((event, login_target.key if login_target else None))
            return []
        if (
            event.class_name is not EventClass.NETWORK_ACTIVITY
            or event.activity != "connect"
            or event.status is not Status.SUCCESS
            or not event.dst_endpoint
            or not event.dst_endpoint.ip
        ):
            return []
        host = self.directory.event_host(event)
        source_key = host or (event.src_endpoint.ip if event.src_endpoint else None)
        origin = self.directory.origin_entity(event)
        dst = event.dst_endpoint.ip
        if not source_key or origin is None:
            return []
        observed_since = self._first_observed.setdefault(source_key, event.time)
        first_seen = dst not in self._baseline[source_key]
        self._baseline[source_key].add(dst)
        if not first_seen or not is_public_ip(dst):
            return []
        if event.time - observed_since < self.learning:
            return []  # still learning this host's normal destinations
        while self._logins and event.time - self._logins[0][0].time > self.window:
            self._logins.popleft()
        related = [
            (login, target)
            for login, target in self._logins
            if login.time <= event.time and (target is None or target == origin.key)
        ]
        if not related:
            return []
        login, target = related[-1]
        port = event.dst_endpoint.port
        techniques = (T1071, T1571) if port and port not in STANDARD_PORTS else (T1071,)
        entities = [
            EntityRef(kind=EntityKind.IP, value=dst),
            EntityRef(kind=EntityKind.HOST, value=host)
            if host
            else EntityRef(kind=EntityKind.IP, value=source_key),
        ]
        if login.actor.user:
            entities.append(EntityRef(kind=EntityKind.USER, value=login.actor.user))
        where = host or source_key
        caveat = "" if target else " The login's target host was not recorded."
        if not self.learning:
            caveat += " No historical baseline was available (batch analysis)."
        return [
            _detection(
                self,
                title=f"First-seen external destination {dst} from {where} after login",
                description=(
                    f"{where} connected to {dst}:{port} for the first time, "
                    f"{int((event.time - login.time).total_seconds() // 60)} minutes after "
                    f"{login.actor.user or 'a user'} logged in.{caveat}"
                ),
                events=[login, event],
                entities=entities,
                score=0.5 if target else 0.35,
                techniques=techniques,
                attributes={
                    "host": host or "",
                    "origin": origin.key,
                    "destination_ip": dst,
                    "destination_port": str(port or ""),
                    "login_event_id": login.event_id,
                },
            )
        ]


@dataclass
class _Series:
    events: deque[Event]
    alerted: bool = False


class BeaconPeriodicity:
    """Statistical detector: regular inter-arrival times of successful connections from one host to
    one public destination and port.

    Fires once per (host, destination, port) when at least ``min_events`` connections have an
    inter-arrival coefficient of variation (stdev / mean) at or below ``max_cv`` and a mean interval
    of at least ``min_mean_seconds``. Random (Poisson-like) traffic has a CV near 1.
    """

    detector_id = "net.beacon_periodicity"
    version = "1"

    def __init__(
        self,
        directory: HostDirectory,
        *,
        min_events: int = 6,
        max_events: int = 12,
        max_cv: float = 0.15,
        min_mean_seconds: float = 30.0,
    ) -> None:
        self.directory = directory
        self.min_events = min_events
        self.max_cv = max_cv
        self.min_mean_seconds = min_mean_seconds
        self._max_events = max_events
        self._series: dict[tuple[str, str, int], _Series] = {}

    @staticmethod
    def interval_stats(times: list[datetime]) -> tuple[float, float]:
        """Mean interval (seconds) and coefficient of variation for ordered timestamps."""
        intervals = [(b - a).total_seconds() for a, b in zip(times, times[1:], strict=False)]
        mean = statistics.fmean(intervals)
        cv = statistics.pstdev(intervals) / mean if mean > 0 else float("inf")
        return mean, cv

    def process(self, event: Event) -> list[Detection]:
        if (
            event.class_name is not EventClass.NETWORK_ACTIVITY
            or event.activity != "connect"
            or event.status is not Status.SUCCESS
            or not event.dst_endpoint
            or not event.dst_endpoint.ip
            or not is_public_ip(event.dst_endpoint.ip)
        ):
            return []
        host = self.directory.event_host(event) or (
            event.src_endpoint.ip if event.src_endpoint else None
        )
        if not host:
            return []
        key = (host, event.dst_endpoint.ip, event.dst_endpoint.port or 0)
        series = self._series.setdefault(key, _Series(events=deque(maxlen=self._max_events)))
        series.events.append(event)
        if series.alerted or len(series.events) < self.min_events:
            return []
        events = list(series.events)
        mean, cv = self.interval_stats([e.time for e in events])
        if mean < self.min_mean_seconds or cv > self.max_cv:
            return []
        series.alerted = True
        origin = self.directory.origin_entity(event)
        dst, port = key[1], key[2]
        techniques = (T1071, T1571) if port and port not in STANDARD_PORTS else (T1071,)
        return [
            _detection(
                self,
                title=f"Periodic beaconing from {host} to {dst}:{port}",
                description=(
                    f"{len(events)} connections from {host} to {dst}:{port} with a mean interval "
                    f"of {mean:.0f}s and coefficient of variation {cv:.3f} "
                    f"(threshold {self.max_cv})."
                ),
                events=events,
                entities=[
                    EntityRef(kind=EntityKind.HOST, value=host)
                    if self.directory.event_host(event)
                    else EntityRef(kind=EntityKind.IP, value=host),
                    EntityRef(kind=EntityKind.IP, value=dst),
                ],
                score=round(1.0 - min(cv / self.max_cv, 1.0) * 0.5, 3),
                techniques=techniques,
                attributes={
                    "host": host,
                    "origin": origin.key if origin else f"ip:{host}",
                    "destination_ip": dst,
                    "destination_port": str(port),
                    "mean_interval_seconds": f"{mean:.1f}",
                    "coefficient_of_variation": f"{cv:.4f}",
                },
            )
        ]


_ALERT_TECHNIQUES: dict[str, tuple[Technique, ...]] = {
    "brute_force": (T1110,),
    "possible_c2_beacon": (T1071,),
}


class ExternalAlert:
    """Pass-through for alerts raised by a third-party sensor (``IDS_ALERT`` lines).

    Argos does not re-judge the sensor; it records the alert as a detection citing the alert event,
    so it can be correlated with Argos's own detections. Techniques come from a fixed mapping of
    alert types and are candidates only.
    """

    detector_id = "ext.sensor_alert"
    version = "1"

    def __init__(self, directory: HostDirectory) -> None:
        self.directory = directory

    def process(self, event: Event) -> list[Detection]:
        if event.class_name is not EventClass.DETECTION_FINDING or event.finding is None:
            return []
        alert_type = event.finding.type
        entities: list[EntityRef] = []
        if event.host:
            entities.append(EntityRef(kind=EntityKind.HOST, value=event.host))
        if event.src_endpoint and event.src_endpoint.ip:
            entities.append(self.directory.resolve_ip(event.src_endpoint.ip))
        if not entities:
            return []
        subject = ", ".join(e.value for e in entities)
        return [
            _detection(
                self,
                title=f"Sensor alert {alert_type} involving {subject}",
                description=(
                    f"An external sensor raised '{alert_type}' with severity "
                    f"{event.severity_id}/6. Argos has not independently confirmed it."
                ),
                events=[event],
                entities=entities,
                score=event.severity_id / 6,
                techniques=_ALERT_TECHNIQUES.get(alert_type, ()),
                attributes={"alert_type": alert_type, "severity_id": str(event.severity_id)},
            )
        ]


def default_detectors(directory: HostDirectory, *, batch: bool = False) -> list[Detector]:
    """The Phase 1 detector set. ``batch=True`` for pasted logs with no history (no learning)."""
    return [
        FailedThenSuccessfulLogin(directory),
        FirstSeenDestinationAfterLogin(directory, learning_minutes=0 if batch else 30),
        BeaconPeriodicity(directory),
        ExternalAlert(directory),
    ]
