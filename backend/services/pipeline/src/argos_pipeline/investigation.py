"""Investigation service: incidents, hypotheses, verdicts, the approval gate and verification.

Consumes ``incidents.updated`` (from detection), ``investigation.commands`` (analyst commands
from the API) and ``actions.executed`` (from ingestion). Produces ``actions.proposed``,
``actions.approved``, ``actions.rejected``, ``simulation.commands`` (verification windows) and
``investigations.updated`` (graph deltas), and records every command's outcome in
``command_results``, where the API waits for it.

It runs the unchanged ``Investigator`` (argos_investigation.workflow). What makes the result
equal to the in-process pipeline:

* **Same evidence horizon.** In-process, a detection is investigated while the event store and
  host directory hold exactly the events up to the one that triggered it. Here every
  ``IncidentUpdate`` carries that event's sequence number, and the investigator's event store and
  directory are advanced to it (from PostgreSQL) before ``on_detection`` runs, never beyond.
* **Same batch boundaries.** Incidents touched during a simulator batch are projected into the
  graph when its ``BatchEnd`` arrives, in sorted order, as ``Platform._ingest`` does at the end
  of a batch; a verification completes on the ``BatchEnd`` of its own window.
* **Same clock.** Commands use the simulator's time from the last ``BatchEnd``
  (``sim_now``); an action's execution time is the simulator's time when ingestion applied it.
* **Approval split, audit unchanged.** ``Investigator.approve`` is ``begin_approval``, the
  executor and ``record_execution``. Here the executor is the ingestion service: the approval is
  recorded, ``actions.approved`` goes to ingestion, and ``record_execution`` runs when
  ``actions.executed`` comes back. The audit trail is identical.
* **Serialised commands.** The API submits one command at a time per generation and waits for
  its result (the in-process lock), so no command interleaves with another's pipeline.

State: records are upserted to PostgreSQL in the same transaction as the ledger entry and the
outbox messages; the audit log is appended with a hash chain. ``recover`` rebuilds the
investigator, its event view, the directory and the graph mirror from those tables.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta
from typing import Any

from argos_api.platform import VERIFICATION_WINDOW_MINUTES
from argos_api.projection import project_incident
from argos_core.entities import HostDirectory
from argos_core.ports import InMemoryAuditLog, InMemoryEventStore, InMemoryGraphStore
from argos_core.records import Action, Incident
from argos_core.transitions import InvalidTransitionError
from argos_investigation.workflow import ApprovalError, Investigator, UnknownRecordError
from argos_messaging.envelope import (
    ActionExecuted,
    ActionMessage,
    AdvanceSimulation,
    ApproveCommand,
    BatchEnd,
    CreateActionCommand,
    Envelope,
    IncidentUpdate,
    InvestigationUpdate,
    MessageType,
    RejectCommand,
    Topic,
    VerifyCommand,
    envelope,
)
from argos_observability import metrics as m
from argos_storage import repositories as repo
from argos_storage.database import Database
from sqlalchemy import Connection

from argos_pipeline.graphsync import TrackingGraph, apply_ops
from argos_pipeline.runtime import Delivered, OutboxWriter, Worker, utcnow

log = logging.getLogger(__name__)
SERVICE = "investigation"
COMMANDS = {
    MessageType.APPROVE,
    MessageType.REJECT,
    MessageType.CREATE_ACTION,
    MessageType.VERIFY,
}
# Client-facing outcome of a domain error: (HTTP status, the error's own client-safe message).
DOMAIN_ERRORS: dict[type[Exception], int] = {
    UnknownRecordError: 404,
    InvalidTransitionError: 409,
    ApprovalError: 422,
}
STALE = "the simulation has been replaced since this request was prepared; reload"
EXECUTION_FAILED = "the simulated environment could not apply the action"


class InvestigationWorker(Worker):
    service = SERVICE
    group = "argos-investigation"
    topics = [
        Topic.INCIDENTS_UPDATED.value,
        Topic.INVESTIGATION_COMMANDS.value,
        Topic.ACTIONS_EXECUTED.value,
    ]

    def __init__(self, *, verification_minutes: int = VERIFICATION_WINDOW_MINUTES) -> None:
        self.verification_window = timedelta(minutes=verification_minutes)
        self._reset(None)

    # -------------------------------------------------------------- state

    def _reset(self, generation_id: str | None) -> None:
        self.generation_id = generation_id
        self.events = InMemoryEventStore()
        self.directory = HostDirectory()
        self.audit = InMemoryAuditLog()
        self.investigator = Investigator(
            events=self.events, directory=self.directory, audit=self.audit
        )
        self.mirror = InMemoryGraphStore()
        self.graph = TrackingGraph(self.mirror)
        self.progress = repo.InvestigationProgress()
        self.persisted_audit = 0
        self.batch_touched: set[str] = set()
        self.revisions: dict[str, int] = {}

    def recover(self, db: Database) -> None:
        with db.snapshot() as conn:
            active = repo.active_generation(conn)
            self._reset(active.generation_id if active else None)
            if active is None:
                return
            gid = active.generation_id
            saved = repo.progress(conn, gid)
            if saved is None:
                return
            self.progress = saved
            self.investigator.restore_state(repo.load_investigation(conn, gid))
            self.audit = InMemoryAuditLog.restore(repo.audit(conn, gid))
            self.investigator.audit = self.audit
            self.persisted_audit = len(self.audit)
            for _seq, event in repo.events_range(conn, gid, 0, saved.watermark):
                self.events.add(event)
                self.directory.learn(event)
            for _revision, ops in repo.graph_deltas(conn, gid):
                apply_ops(self.mirror, ops)
            pending = saved.pending or {}
            self.batch_touched = set(pending.get("batch_touched", []))
            self.revisions = {iid: int(rev) for iid, rev in pending.get("revisions", {}).items()}
        log.info(
            "investigation state recovered",
            extra={
                "generation_id": gid,
                "incidents": len(self.investigator.incidents),
                "watermark": saved.watermark,
            },
        )

    def accepts(self, conn: Connection, message: Envelope) -> bool:
        # Commands for a replaced run are answered (409), not silently dropped.
        return message.message_type in COMMANDS or super().accepts(conn, message)

    # -------------------------------------------------------------- dispatch

    def handle(self, conn: Connection, delivered: Delivered, out: OutboxWriter) -> None:
        message = delivered.message
        if message.message_type in COMMANDS:
            active = repo.active_generation(conn)
            if active is None or active.generation_id != message.generation_id:
                self._complete(conn, message.typed().command_id, error=(409, STALE))
                return
        if message.generation_id != self.generation_id:
            self._reset(message.generation_id)
        touched: set[str] = set()
        known_actions = set(self.investigator.actions)
        payload = message.typed()
        if isinstance(payload, IncidentUpdate):
            self._on_incident_update(conn, payload, touched, out)
        elif isinstance(payload, BatchEnd):
            self._on_batch_end(conn, message, payload, touched, out)
        elif isinstance(payload, ApproveCommand) and message.message_type is MessageType.APPROVE:
            self._approve(conn, message, payload, touched, out)
        elif isinstance(payload, RejectCommand):
            self._reject(conn, message, payload, touched, out)
        elif isinstance(payload, CreateActionCommand):
            self._create_action(conn, message, payload, touched, out)
        elif isinstance(payload, VerifyCommand):
            self._verify(conn, message, payload, touched, out)
        elif isinstance(payload, ActionExecuted):
            self._executed(conn, message, payload, touched, out)
        else:
            raise ValueError(f"investigation does not handle {message.message_type.value}")
        self._announce_proposals(message, known_actions, out)
        self._persist(conn, touched)

    # -------------------------------------------------------------- pipeline messages

    def _advance_to(self, conn: Connection, sequence: int) -> None:
        """Bring the event view and directory to ``sequence`` (never beyond)."""
        if sequence <= self.progress.watermark:
            return
        assert self.generation_id is not None  # noqa: S101 - set by handle
        for _seq, event in repo.events_range(
            conn, self.generation_id, self.progress.watermark, sequence
        ):
            self.events.add(event)
            self.directory.learn(event)
        self.progress.watermark = sequence

    def _merged(self, snapshot: Incident) -> Incident:
        """The investigator's incident with the correlator's fields from ``snapshot``.

        In-process the correlator and the investigator share one ``Incident`` object: the
        correlator writes detections, events, entities and the time span; investigation writes
        status and investigation state. Here each side owns its fields of its own copy."""
        existing = self.investigator.incidents.get(snapshot.incident_id)
        if existing is None:
            return snapshot.model_copy(deep=True)
        existing.detection_ids = list(snapshot.detection_ids)
        existing.event_ids = list(snapshot.event_ids)
        existing.entity_keys = list(snapshot.entity_keys)
        existing.first_seen = snapshot.first_seen
        existing.last_seen = snapshot.last_seen
        return existing

    def _on_incident_update(
        self, conn: Connection, update: IncidentUpdate, touched: set[str], out: OutboxWriter
    ) -> None:
        self._advance_to(conn, update.sequence)
        incident = self._merged(update.incident)
        self.investigator.on_detection(
            incident, update.detection, created=update.created, now=update.detection.time
        )
        touched.add(incident.incident_id)
        self.batch_touched.add(incident.incident_id)
        if out.origin_ms:
            m.EVENT_TO_INCIDENT.observe(max(0.0, time.time() - int(out.origin_ms) / 1000))

    def _on_batch_end(
        self,
        conn: Connection,
        message: Envelope,
        batch: BatchEnd,
        touched: set[str],
        out: OutboxWriter,
    ) -> None:
        self._advance_to(conn, batch.last_sequence)
        self.progress.sim_now = batch.sim_now
        projected = sorted(self.batch_touched)
        for incident_id in projected:
            self._project(incident_id)
        # Persist them too: _emit_update gives each a new graph revision, which the API compares
        # with the projector's cursor to report the graph as consistent or catching up.
        touched.update(projected)
        self.batch_touched.clear()
        pending = (self.progress.pending or {}).get("verification")
        if pending and pending["command_id"] == batch.command_id:
            incident_id = pending["incident_id"]
            window_start = datetime.fromisoformat(pending["window_start"])
            window_end = datetime.fromisoformat(pending["window_end"])
            result = self.investigator.complete_verification(
                incident_id,
                window_start=window_start,
                window_end=window_end,
                window_events=self.events.between(window_start, window_end),
            )
            self._project(incident_id)
            touched.add(incident_id)
            projected.append(incident_id)
            self._set_pending("verification", None)
            self._complete(
                conn,
                batch.command_id,
                result={
                    "result": result.model_dump(mode="json"),
                    "incident": self.investigator.incident(incident_id).model_dump(mode="json"),
                },
            )
        else:
            self._complete(conn, batch.command_id, result={})
        self._emit_update(conn, message, projected, batch.command_id, out)
        repo.add_update(conn, message.generation_id, "simulation", None)

    # -------------------------------------------------------------- commands

    def _now(self) -> datetime:
        if self.progress.sim_now is None:
            raise InvalidTransitionError("investigation: the simulation has not finished starting")
        return self.progress.sim_now

    def _domain_error(self, conn: Connection, command_id: str, exc: Exception) -> bool:
        for kind, status in DOMAIN_ERRORS.items():
            if isinstance(exc, kind):
                self._complete(conn, command_id, error=(status, str(exc)))
                return True
        return False

    def _approve(
        self,
        conn: Connection,
        message: Envelope,
        cmd: ApproveCommand,
        touched: set[str],
        out: OutboxWriter,
    ) -> None:
        try:
            action = self.investigator.begin_approval(
                cmd.action_id, approver=cmd.approver, reason=cmd.reason, now=self._now()
            )
        except (UnknownRecordError, InvalidTransitionError, ApprovalError) as exc:
            self._domain_error(conn, cmd.command_id, exc)
            return
        touched.add(action.incident_id)
        approvals = dict((self.progress.pending or {}).get("approvals", {}))
        approvals[action.action_id] = cmd.command_id
        self._set_pending("approvals", approvals)
        self._emit_action(
            MessageType.ACTION_APPROVED,
            Topic.ACTIONS_APPROVED,
            message,
            action,
            cmd.command_id,
            out,
        )

    def _executed(
        self,
        conn: Connection,
        message: Envelope,
        fact: ActionExecuted,
        touched: set[str],
        out: OutboxWriter,
    ) -> None:
        approvals = dict((self.progress.pending or {}).get("approvals", {}))
        approvals.pop(fact.action_id, None)
        self._set_pending("approvals", approvals)
        if fact.error is not None or fact.effect is None:
            # In-process the executor's exception propagates (HTTP 500) and the action stays
            # executing; the same here.
            self._complete(conn, fact.command_id, error=(500, EXECUTION_FAILED))
            return
        action = self.investigator.record_execution(
            fact.action_id, effect=fact.effect, now=fact.executed_at
        )
        self._project(action.incident_id)
        touched.add(action.incident_id)
        self._emit_update(conn, message, [action.incident_id], fact.command_id, out)
        self._complete(conn, fact.command_id, result={"action": action.model_dump(mode="json")})

    def _reject(
        self,
        conn: Connection,
        message: Envelope,
        cmd: RejectCommand,
        touched: set[str],
        out: OutboxWriter,
    ) -> None:
        try:
            action = self.investigator.reject(
                cmd.action_id, approver=cmd.approver, reason=cmd.reason, now=self._now()
            )
        except (UnknownRecordError, InvalidTransitionError, ApprovalError) as exc:
            self._domain_error(conn, cmd.command_id, exc)
            return
        self._project(action.incident_id)
        touched.add(action.incident_id)
        self._emit_action(
            MessageType.ACTION_REJECTED,
            Topic.ACTIONS_REJECTED,
            message,
            action,
            cmd.command_id,
            out,
        )
        self._emit_update(conn, message, [action.incident_id], cmd.command_id, out)
        self._complete(conn, cmd.command_id, result={"action": action.model_dump(mode="json")})

    def _create_action(
        self,
        conn: Connection,
        message: Envelope,
        cmd: CreateActionCommand,
        touched: set[str],
        out: OutboxWriter,
    ) -> None:
        try:
            action = self.investigator.create_action(
                cmd.incident_id,
                action_type=cmd.action_type,
                target=cmd.target,
                rationale=cmd.rationale,
                analyst=cmd.analyst,
                now=self._now(),
            )
        except (UnknownRecordError, InvalidTransitionError, ApprovalError) as exc:
            self._domain_error(conn, cmd.command_id, exc)
            return
        self._project(cmd.incident_id)
        touched.add(cmd.incident_id)
        self._emit_update(conn, message, [cmd.incident_id], cmd.command_id, out)
        self._complete(conn, cmd.command_id, result={"action": action.model_dump(mode="json")})

    def _verify(
        self,
        conn: Connection,
        message: Envelope,
        cmd: VerifyCommand,
        touched: set[str],
        out: OutboxWriter,
    ) -> None:
        try:
            now = self._now()
            executed = self.investigator.start_verification(cmd.incident_id, now=now)
        except (UnknownRecordError, InvalidTransitionError, ApprovalError) as exc:
            self._domain_error(conn, cmd.command_id, exc)
            return
        window_start = max(a.executed_at or now for a in executed)
        window_end = now + self.verification_window
        touched.add(cmd.incident_id)
        self._set_pending(
            "verification",
            {
                "command_id": cmd.command_id,
                "incident_id": cmd.incident_id,
                "window_start": window_start.isoformat(),
                "window_end": window_end.isoformat(),
            },
        )
        out.emit(
            Topic.SIMULATION_COMMANDS.value,
            message.generation_id,
            envelope(
                MessageType.ADVANCE_SIMULATION,
                AdvanceSimulation(command_id=cmd.command_id, until=window_end),
                generation_id=message.generation_id,
                natural_key=cmd.command_id,
                correlation_id=message.correlation_id,
                produced_by=SERVICE,
            ),
        )

    # -------------------------------------------------------------- outputs

    def _project(self, incident_id: str) -> None:
        project_incident(
            incident_id,
            investigator=self.investigator,
            events=self.events,
            directory=self.directory,
            graph=self.graph,
        )

    def _emit_update(
        self,
        conn: Connection,
        message: Envelope,
        incident_ids: list[str],
        cause: str,
        out: OutboxWriter,
    ) -> None:
        ops = self.graph.delta()
        if not ops and not incident_ids:
            return
        self.progress.revision += 1
        revision = self.progress.revision
        for incident_id in incident_ids:
            self.revisions[incident_id] = revision
        update = InvestigationUpdate(
            revision=revision,
            incident_ids=tuple(dict.fromkeys(incident_ids)),
            cause=cause,
            ops=tuple(ops),
        )
        assert self.generation_id is not None  # noqa: S101
        repo.add_graph_delta(
            conn,
            self.generation_id,
            revision,
            list(update.incident_ids),
            [op.model_dump(mode="json") for op in ops],
        )
        out.emit(
            Topic.INVESTIGATIONS_UPDATED.value,
            message.generation_id,
            envelope(
                MessageType.INVESTIGATION_UPDATE,
                update,
                generation_id=message.generation_id,
                natural_key=str(revision),
                correlation_id=message.correlation_id,
                produced_by=SERVICE,
            ),
        )

    def _emit_action(
        self,
        kind: MessageType,
        topic: Topic,
        message: Envelope,
        action: Action,
        command_id: str | None,
        out: OutboxWriter,
    ) -> None:
        out.emit(
            topic.value,
            action.incident_id,
            envelope(
                kind,
                ActionMessage(
                    command_id=command_id,
                    action=action.model_copy(deep=True),
                    decided_at=self.progress.sim_now,
                ),
                generation_id=message.generation_id,
                natural_key=action.action_id,
                correlation_id=message.correlation_id,
                produced_by=SERVICE,
            ),
        )

    def _announce_proposals(self, message: Envelope, known: set[str], out: OutboxWriter) -> None:
        command_id = message.typed().command_id if message.message_type in COMMANDS else None
        for action_id, action in self.investigator.actions.items():
            if action_id not in known:
                self._emit_action(
                    MessageType.ACTION_PROPOSED,
                    Topic.ACTIONS_PROPOSED,
                    message,
                    action,
                    command_id,
                    out,
                )

    def _set_pending(self, key: str, value: Any) -> None:
        pending = dict(self.progress.pending or {})
        if value:
            pending[key] = value
        else:
            pending.pop(key, None)
        self.progress.pending = pending

    def _complete(
        self,
        conn: Connection,
        command_id: str,
        *,
        result: dict[str, Any] | None = None,
        error: tuple[int, str] | None = None,
    ) -> None:
        if error is not None:
            repo.complete_command(
                conn, command_id, ok=False, now=utcnow(), http_status=error[0], error=error[1]
            )
        else:
            repo.complete_command(conn, command_id, ok=True, now=utcnow(), result=result)

    def _persist(self, conn: Connection, touched: set[str]) -> None:
        assert self.generation_id is not None  # noqa: S101
        gid = self.generation_id
        state = self.investigator.export_state()
        repo.save_investigation(conn, gid, state, touched, self.revisions)
        new_records = self.audit.since(self.persisted_audit)
        repo.append_audit(conn, gid, new_records)
        self.persisted_audit = len(self.audit)
        pending = dict(self.progress.pending or {})
        pending["batch_touched"] = sorted(self.batch_touched)
        pending["revisions"] = dict(self.revisions)
        self.progress.pending = pending
        repo.save_progress(conn, gid, self.progress)
        for incident_id in sorted(touched):
            repo.add_update(conn, gid, "incident", incident_id)
