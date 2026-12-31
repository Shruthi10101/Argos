"""Versioned message envelopes and the topic contract (docs/ARCHITECTURE.md §7).

Every Kafka record is one ``Envelope``, JSON-encoded, with these headers:

* ``argos-schema-version``: the envelope schema version (``SCHEMA_VERSION``). A consumer refuses
  a version it does not know (dead-lettered, never guessed at).
* ``argos-message-type`` and ``argos-message-id``: duplicated from the body so tooling can route
  and deduplicate without decoding the value.
* ``argos-correlation-id``: the command or run that caused the message.
* ``traceparent`` / ``tracestate``: W3C trace context, so spans join across services.

Message IDs are deterministic (UUIDv5 over the message type, generation and a natural key), so
a message re-produced after a crash has the same ID as the original and consumers' idempotency
ledgers drop it. Payloads are typed; ``decode`` validates the payload against its message type.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from argos_core.detections import Detection
from argos_core.events import Event
from argos_core.ports import GraphEdge, GraphNode
from argos_core.records import Action, ActionType, Incident
from pydantic import BaseModel, ConfigDict, Field, ValidationError

SCHEMA_VERSION: Literal[1] = 1
MESSAGE_NAMESPACE = uuid.UUID("5d0b8c3e-7f41-4a52-9e1a-3c6d2b9f0a71")

HEADER_SCHEMA = "argos-schema-version"
HEADER_TYPE = "argos-message-type"
HEADER_ID = "argos-message-id"
HEADER_CORRELATION = "argos-correlation-id"
TRACE_HEADERS = ("traceparent", "tracestate")
# Wall-clock milliseconds at which ingestion published the source event; carried from message to
# message so downstream services can measure event-to-detection and event-to-incident latency.
HEADER_ORIGIN = "argos-origin-ms"

# The largest encoded envelope a producer will send. Topics are created with a matching
# max.message.bytes (deploy/compose/kafka-topics.sh); larger payloads are split by the producer
# (graph deltas) or refused.
MAX_MESSAGE_BYTES = 1_000_000


class Topic(StrEnum):
    SIMULATION_COMMANDS = "simulation.commands"
    EVENTS_NORMALIZED = "events.normalized"
    DETECTIONS = "detections"
    INCIDENTS_UPDATED = "incidents.updated"
    INVESTIGATION_COMMANDS = "investigation.commands"
    ACTIONS_PROPOSED = "actions.proposed"
    ACTIONS_APPROVED = "actions.approved"
    ACTIONS_REJECTED = "actions.rejected"
    ACTIONS_EXECUTED = "actions.executed"
    INVESTIGATIONS_UPDATED = "investigations.updated"


def dead_letter_topic(group: str) -> str:
    return f"{group}.dlq"


class MessageType(StrEnum):
    START_SIMULATION = "simulation.start"
    ADVANCE_SIMULATION = "simulation.advance"
    EVENT = "event.normalized"
    BATCH_END = "batch.end"
    DETECTION = "detection.emitted"
    INCIDENT_UPDATE = "incident.updated"
    APPROVE = "command.approve"
    REJECT = "command.reject"
    CREATE_ACTION = "command.create_action"
    VERIFY = "command.verify"
    ACTION_PROPOSED = "action.proposed"
    ACTION_APPROVED = "action.approved"
    ACTION_REJECTED = "action.rejected"
    ACTION_EXECUTED = "action.executed"
    INVESTIGATION_UPDATE = "investigation.updated"


class _Payload(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


# ------------------------------------------------------------------ simulation commands


class StartSimulation(_Payload):
    """Start the generation's run. Its scenario spec and seed are in ``generations``."""

    command_id: str
    scenario_id: str
    seed: int


class AdvanceSimulation(_Payload):
    """Run the simulator to ``until`` (a verification window). ``command_id`` is the verify
    command that asked for it; the batch's ``BatchEnd`` carries it back."""

    command_id: str
    until: datetime


# ------------------------------------------------------------------ pipeline


class EventMessage(_Payload):
    """One normalised event at ``sequence``: its 1-based position in the generation's stream."""

    sequence: int = Field(ge=1)
    batch_id: str
    event: Event


class BatchEnd(_Payload):
    """Marks the end of one simulator batch (a run or a verification window).

    Ingestion emits it on ``events.normalized`` after the batch's last event; detection forwards
    it on ``incidents.updated`` once every event of the batch has been processed. It is the
    watermark that lets investigation act exactly where the in-process pipeline did."""

    batch_id: str
    command_id: str
    last_sequence: int = Field(ge=0)
    sim_now: datetime
    event_count: int = Field(ge=0)


class DetectionMessage(_Payload):
    sequence: int = Field(ge=1)
    trigger_event_id: str
    detection: Detection


class IncidentUpdate(_Payload):
    """The correlator attached ``detection`` to ``incident`` while processing event
    ``sequence``. ``incident`` carries the correlator's fields only (detections, events,
    entities, time span); investigation owns status and investigation state."""

    sequence: int = Field(ge=1)
    incident: Incident
    detection: Detection
    created: bool


# ------------------------------------------------------------------ analyst commands


class ApproveCommand(_Payload):
    command_id: str
    action_id: str
    approver: str = Field(max_length=100)
    reason: str = Field(default="", max_length=500)


class RejectCommand(ApproveCommand):
    pass


class CreateActionCommand(_Payload):
    command_id: str
    incident_id: str
    action_type: ActionType
    target: str = Field(max_length=200)
    rationale: str = Field(default="", max_length=500)
    analyst: str = Field(max_length=100)


class VerifyCommand(_Payload):
    command_id: str
    incident_id: str


# ------------------------------------------------------------------ action facts


class ActionMessage(_Payload):
    """An action as investigation recorded it (proposed, approved or rejected)."""

    command_id: str | None
    action: Action
    decided_at: datetime | None = None  # simulated time; unknown while a run is starting


class ActionExecuted(_Payload):
    """The simulated environment applied (or refused) an approved action.

    ``effect`` is set on success; ``error`` holds a client-safe reason otherwise."""

    command_id: str
    action_id: str
    executed_at: datetime
    effect: str | None = None
    error: str | None = None


# ------------------------------------------------------------------ graph projection


class UpsertNode(_Payload):
    op: Literal["node"] = "node"
    node: GraphNode


class UpsertEdge(_Payload):
    op: Literal["edge"] = "edge"
    edge: GraphEdge


class RemoveOutgoing(_Payload):
    """Drop ``node_id``'s outgoing edges of these kinds (followed by upserts of the edges that
    remain), exactly the operation the projection itself performs."""

    op: Literal["remove_outgoing"] = "remove_outgoing"
    node_id: str
    kinds: tuple[str, ...]


GraphOp = Annotated[UpsertNode | UpsertEdge | RemoveOutgoing, Field(discriminator="op")]


class InvestigationUpdate(_Payload):
    """A change to one or more incidents and the graph delta it implies.

    ``revision`` increases by one per message within a generation; the graph projector applies
    deltas in revision order and records the last revision applied, so a redelivered message
    changes nothing."""

    revision: int = Field(ge=1)
    incident_ids: tuple[str, ...]
    cause: str
    ops: tuple[GraphOp, ...] = ()


PAYLOADS: dict[MessageType, type[_Payload]] = {
    MessageType.START_SIMULATION: StartSimulation,
    MessageType.ADVANCE_SIMULATION: AdvanceSimulation,
    MessageType.EVENT: EventMessage,
    MessageType.BATCH_END: BatchEnd,
    MessageType.DETECTION: DetectionMessage,
    MessageType.INCIDENT_UPDATE: IncidentUpdate,
    MessageType.APPROVE: ApproveCommand,
    MessageType.REJECT: RejectCommand,
    MessageType.CREATE_ACTION: CreateActionCommand,
    MessageType.VERIFY: VerifyCommand,
    MessageType.ACTION_PROPOSED: ActionMessage,
    MessageType.ACTION_APPROVED: ActionMessage,
    MessageType.ACTION_REJECTED: ActionMessage,
    MessageType.ACTION_EXECUTED: ActionExecuted,
    MessageType.INVESTIGATION_UPDATE: InvestigationUpdate,
}


class Envelope(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal[1] = SCHEMA_VERSION
    message_id: str = Field(min_length=1, max_length=64)
    message_type: MessageType
    generation_id: str = Field(min_length=1, max_length=64)
    correlation_id: str = Field(min_length=1, max_length=64)
    produced_by: str = Field(min_length=1, max_length=64)
    payload: dict[str, Any]

    def typed(self) -> Any:
        """The payload as its message type's model."""
        return PAYLOADS[self.message_type].model_validate(self.payload)


class SchemaError(ValueError):
    """A record that is not a valid envelope of a known schema version. Never retried."""


def message_id_for(message_type: MessageType, generation_id: str, key: str) -> str:
    """Deterministic message ID: the same logical message always gets the same ID."""
    return str(uuid.uuid5(MESSAGE_NAMESPACE, f"{message_type.value}|{generation_id}|{key}"))


def envelope(
    message_type: MessageType,
    payload: _Payload,
    *,
    generation_id: str,
    natural_key: str,
    correlation_id: str,
    produced_by: str,
) -> Envelope:
    expected = PAYLOADS[message_type]
    if not isinstance(payload, expected):
        raise TypeError(f"{message_type.value} needs a {expected.__name__} payload")
    return Envelope(
        message_id=message_id_for(message_type, generation_id, natural_key),
        message_type=message_type,
        generation_id=generation_id,
        correlation_id=correlation_id,
        produced_by=produced_by,
        payload=payload.model_dump(mode="json"),
    )


def encode(message: Envelope) -> bytes:
    data = message.model_dump_json().encode()
    if len(data) > MAX_MESSAGE_BYTES:
        raise ValueError(f"encoded message is {len(data)} bytes; the limit is {MAX_MESSAGE_BYTES}")
    return data


def headers_for(message: Envelope, trace: dict[str, str] | None = None) -> dict[str, str]:
    headers = {
        HEADER_SCHEMA: str(message.schema_version),
        HEADER_TYPE: message.message_type.value,
        HEADER_ID: message.message_id,
        HEADER_CORRELATION: message.correlation_id,
    }
    for name in (*TRACE_HEADERS, HEADER_ORIGIN):
        if trace and name in trace:
            headers[name] = trace[name]
    return headers


def decode(value: bytes, headers: dict[str, str] | None = None) -> Envelope:
    """Parse and validate a record. Raises ``SchemaError`` for anything unusable."""
    version = (headers or {}).get(HEADER_SCHEMA)
    if version is not None and version != str(SCHEMA_VERSION):
        raise SchemaError(f"unsupported schema version {version!r}")
    try:
        raw = json.loads(value)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SchemaError("record value is not JSON") from exc
    if not isinstance(raw, dict):
        raise SchemaError("record value is not an object")
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise SchemaError(f"unsupported schema version {raw.get('schema_version')!r}")
    try:
        message = Envelope.model_validate(raw)
        message.typed()
    except ValidationError as exc:
        raise SchemaError(f"invalid envelope ({exc.error_count()} validation errors)") from exc
    return message
