"""Temporal, entity-based correlation of detections into incidents.

A detection joins an existing incident when it shares at least one entity (user, host or IP) with
it and lies within ``window`` of the incident's activity in either direction: it starts no more
than ``window`` after the incident's last activity and ends no more than ``window`` before the
incident's first. The second bound matters for out-of-order delivery; without it an arbitrarily
old detection would join a newer incident. Otherwise it opens a new incident.

Resolved or benign-closed incidents can receive new detections; the investigation then reopens
them, which is how verification notices a threat reappearing.

Limitation (Phase 1): if a detection matches several incidents it joins the earliest one; the
incidents are not merged.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from argos_core.detections import Detection
from argos_core.records import Incident, record_id


@dataclass(frozen=True)
class CorrelationResult:
    incident: Incident
    created: bool


class Correlator:
    def __init__(self, *, window_minutes: int = 120) -> None:
        self.window = timedelta(minutes=window_minutes)
        self.incidents: dict[str, Incident] = {}

    def add(self, detection: Detection) -> CorrelationResult:
        keys = {entity.key for entity in detection.entities}
        candidates = [
            incident
            for incident in self.incidents.values()
            if keys & set(incident.entity_keys)
            and detection.first_time - incident.last_seen <= self.window
            and incident.first_seen - detection.time <= self.window
        ]
        if not candidates:
            incident = Incident(
                incident_id=record_id("incident", detection.detection_id),
                title=detection.title,
                detection_ids=[detection.detection_id],
                event_ids=list(detection.event_ids),
                entity_keys=sorted(keys),
                first_seen=detection.first_time,
                last_seen=detection.time,
            )
            self.incidents[incident.incident_id] = incident
            return CorrelationResult(incident=incident, created=True)

        incident = min(candidates, key=lambda i: (i.first_seen, i.incident_id))
        if detection.detection_id not in incident.detection_ids:
            incident.detection_ids.append(detection.detection_id)
        for event_id in detection.event_ids:
            if event_id not in incident.event_ids:
                incident.event_ids.append(event_id)
        incident.entity_keys = sorted(set(incident.entity_keys) | keys)
        incident.first_seen = min(incident.first_seen, detection.first_time)
        incident.last_seen = max(incident.last_seen, detection.time)
        return CorrelationResult(incident=incident, created=False)
