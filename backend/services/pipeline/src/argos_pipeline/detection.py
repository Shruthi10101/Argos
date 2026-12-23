"""Detection and correlation service.

Consumes ``events.normalized``; produces ``detections`` and ``incidents.updated``; stores
detections in PostgreSQL.

Per event, exactly as the in-process pipeline (``argos_api.platform.Platform._ingest``): learn
host bindings, run every detector in order, correlate each detection into an incident. The
detectors and the correlator are the unchanged Phase 1/2 code.

Stateful detectors across process boundaries. Detector windows, the host directory and the
correlator's incidents live in memory. They are a pure function of the generation's event
stream, so they are not checkpointed: ``recover`` replays the generation's stored events (up to
the position this service last committed) through fresh detectors and discards the output,
which was committed and published the first time. This is exact (the same code over the same
ordered input) and costs one pass over the generation's events per restart; snapshotting
detector state is the Phase 5 optimisation for long streams.

Ordering. The detectors and the correlator need the global event order (the correlator groups
detections across entities and time). ``events.normalized`` therefore has one partition, and
events must arrive with consecutive sequence numbers; one active consumer per group processes
them (a second instance waits as a standby).
"""

from __future__ import annotations

import logging
import time

from argos_core.detections import Detection
from argos_core.entities import HostDirectory
from argos_detection.correlation import Correlator
from argos_detection.detectors import Detector, default_detectors
from argos_messaging.envelope import (
    BatchEnd,
    DetectionMessage,
    EventMessage,
    IncidentUpdate,
    MessageType,
    Topic,
    envelope,
)
from argos_observability import metrics as m
from argos_storage import repositories as repo
from argos_storage.database import Database
from sqlalchemy import Connection

from argos_pipeline.runtime import Delivered, OutboxWriter, Worker

log = logging.getLogger(__name__)
SERVICE = "detection"


class SequenceGapError(RuntimeError):
    """An event arrived out of order. Its message is diagnostic-safe."""


class DetectionWorker(Worker):
    service = SERVICE
    group = "argos-detection"
    topics = [Topic.EVENTS_NORMALIZED.value]

    def __init__(self) -> None:
        self._reset(None)

    def _reset(self, generation_id: str | None) -> None:
        self.generation_id = generation_id
        self.directory = HostDirectory()
        self.detectors: list[Detector] = default_detectors(self.directory)
        self.correlator = Correlator()
        self.position = 0  # last event sequence processed

    def recover(self, db: Database) -> None:
        with db.snapshot() as conn:
            active = repo.active_generation(conn)
            self._reset(active.generation_id if active else None)
            if active is None:
                return
            checkpoint_generation, position = repo.service_state(conn, self.group)
            if checkpoint_generation != active.generation_id:
                return
            replayed = repo.events_range(conn, active.generation_id, 0, position)
        for seq, event in replayed:
            self.directory.learn(event)
            for detector in self.detectors:
                for detection in detector.process(event):
                    self.correlator.add(detection)
            self.position = seq
        if self.position != position:
            raise SequenceGapError(f"replay reached {self.position}, checkpoint is {position}")
        log.info(
            "detection state recovered by replay",
            extra={"generation_id": self.generation_id, "events": len(replayed)},
        )

    def handle(self, conn: Connection, delivered: Delivered, out: OutboxWriter) -> None:
        message = delivered.message
        if message.generation_id != self.generation_id:
            # First message of a new run (accepts() already checked it is the active one).
            self._reset(message.generation_id)
        payload = message.typed()
        gid = message.generation_id
        if isinstance(payload, EventMessage):
            if payload.sequence <= self.position:
                return  # already applied (e.g. replayed by recover before redelivery)
            if payload.sequence != self.position + 1:
                raise SequenceGapError(f"event {payload.sequence} arrived after {self.position}")
            self._process(conn, message.correlation_id, gid, payload, out, delivered)
            repo.set_service_state(conn, self.group, gid, self.position)
        elif isinstance(payload, BatchEnd):
            if payload.last_sequence > self.position:
                raise SequenceGapError(
                    f"batch end at {payload.last_sequence} but processed up to {self.position}"
                )
            out.emit(
                Topic.INCIDENTS_UPDATED.value,
                "batch",
                envelope(
                    MessageType.BATCH_END,
                    payload,
                    generation_id=gid,
                    natural_key=f"detection|{payload.batch_id}",
                    correlation_id=message.correlation_id,
                    produced_by=SERVICE,
                ),
            )
        else:
            raise ValueError(f"detection does not handle {message.message_type.value}")

    def _process(
        self,
        conn: Connection,
        correlation: str,
        gid: str,
        payload: EventMessage,
        out: OutboxWriter,
        delivered: Delivered,
    ) -> None:
        event = payload.event
        if delivered.record.timestamp_ms:
            # Downstream latency is measured from this event's publication by ingestion.
            out.origin_ms = str(delivered.record.timestamp_ms)
        self.directory.learn(event)
        stored: list[tuple[int, str, int, Detection]] = []
        emitted = 0
        for detector in self.detectors:
            for detection in detector.process(event):
                result = self.correlator.add(detection)
                stored.append((payload.sequence, event.event_id, emitted, detection))
                out.emit(
                    Topic.DETECTIONS.value,
                    detection.detection_id,
                    envelope(
                        MessageType.DETECTION,
                        DetectionMessage(
                            sequence=payload.sequence,
                            trigger_event_id=event.event_id,
                            detection=detection,
                        ),
                        generation_id=gid,
                        # By position: a detector may emit the same detection ID again, and
                        # each emission is a distinct message (as in-process, where each one
                        # reaches the correlator and the investigator).
                        natural_key=f"{payload.sequence}|{emitted}",
                        correlation_id=correlation,
                        produced_by=SERVICE,
                    ),
                )
                out.emit(
                    Topic.INCIDENTS_UPDATED.value,
                    result.incident.incident_id,
                    envelope(
                        MessageType.INCIDENT_UPDATE,
                        IncidentUpdate(
                            sequence=payload.sequence,
                            incident=result.incident.model_copy(deep=True),
                            detection=detection,
                            created=result.created,
                        ),
                        generation_id=gid,
                        natural_key=f"{payload.sequence}|{emitted}",
                        correlation_id=correlation,
                        produced_by=SERVICE,
                    ),
                )
                emitted += 1
        if stored:
            repo.add_detections(conn, gid, stored)
            published_ms = delivered.record.timestamp_ms
            if published_ms:
                m.EVENT_TO_DETECTION.observe(max(0.0, time.time() - published_ms / 1000))
        self.position = payload.sequence
