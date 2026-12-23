"""Ingestion service: owns the simulator and the simulated environment.

Consumes ``simulation.commands`` (start a run, advance simulated time) and ``actions.approved``
(apply a response action); produces ``events.normalized`` and ``actions.executed``.

Durability of the simulation. The simulator is deterministic given its spec, seed and the
sequence of steps applied to it (advance to time T, apply action A at the current time). Every
step is appended to ``simulation_journal`` in the same transaction as the events it emitted,
the effect it caused (``sim_action_effects``) and the outbox messages announcing them. After a
restart, ``recover`` rebuilds the simulator by replaying the journal and checks that the replay
emits exactly the events already stored (same count and IDs); a mismatch stops the service
rather than continuing from a different world. So an applied action's *effect* (a blocked IP, a
disabled account) survives a crash with the ledger entry that recorded it, never one without the
other.

Ordering. Events of a batch get consecutive sequence numbers continuing the generation's stream
and are published in that order, followed by a ``BatchEnd`` marker. ``events.normalized`` has one
partition in Phase 3 (docs/ARCHITECTURE.md §7), keyed by the event's primary entity.
"""

from __future__ import annotations

import logging
from datetime import datetime

from argos_core.events import Event
from argos_ingestion.scenario import ScenarioSpec
from argos_ingestion.simulator import SimulationActionError, Simulator
from argos_messaging.envelope import (
    ActionExecuted,
    ActionMessage,
    AdvanceSimulation,
    BatchEnd,
    Envelope,
    EventMessage,
    MessageType,
    StartSimulation,
    Topic,
    envelope,
)
from argos_storage import repositories as repo
from argos_storage.database import Database
from sqlalchemy import Connection

from argos_pipeline.runtime import Delivered, OutboxWriter, Worker

log = logging.getLogger(__name__)
SERVICE = "ingestion"


class RecoveryError(RuntimeError):
    """Replaying the journal did not reproduce the stored events. Never retried blindly."""


def primary_key(event: Event) -> str:
    """Partition key: the event's host, else its user (docs/ARCHITECTURE.md §7)."""
    return event.host or (event.actor.user if event.actor and event.actor.user else "unattributed")


class IngestionWorker(Worker):
    service = SERVICE
    group = "argos-ingestion"
    topics = [Topic.SIMULATION_COMMANDS.value, Topic.ACTIONS_APPROVED.value]

    def __init__(self) -> None:
        self.generation_id: str | None = None
        self.simulator: Simulator | None = None
        self.next_sequence = 1

    # -------------------------------------------------------------- recovery

    def recover(self, db: Database) -> None:
        self.generation_id, self.simulator, self.next_sequence = None, None, 1
        with db.snapshot() as conn:
            active = repo.active_generation(conn)
            if active is None:
                return
            steps = repo.journal(conn, active.generation_id)
            stored = repo.event_count(conn, active.generation_id)
            if not steps:
                self.generation_id = active.generation_id
                return
            simulator = Simulator(ScenarioSpec.model_validate(active.spec), seed=active.seed)
            emitted: list[Event] = []
            for _step, kind, payload in steps:
                if kind == "advance":
                    emitted.extend(simulator.run_until(datetime.fromisoformat(payload["until"])))
                elif kind == "apply_action":
                    simulator.apply_action(payload["action_type"], payload["target"])
            if len(emitted) != stored:
                raise RecoveryError(
                    f"journal replay emitted {len(emitted)} events; {stored} are stored"
                )
            if emitted:
                last = repo.events_range(conn, active.generation_id, stored - 1, stored)
                if last and last[0][1].event_id != emitted[-1].event_id:
                    raise RecoveryError("journal replay diverged from the stored events")
            self.generation_id = active.generation_id
            self.simulator = simulator
            self.next_sequence = stored + 1
        log.info(
            "simulator recovered",
            extra={"generation_id": self.generation_id, "events": self.next_sequence - 1},
        )

    # -------------------------------------------------------------- messages

    def handle(self, conn: Connection, delivered: Delivered, out: OutboxWriter) -> None:
        message = delivered.message
        payload = message.typed()
        if isinstance(payload, StartSimulation):
            self._start(conn, message, payload, out)
        elif isinstance(payload, AdvanceSimulation):
            self._advance(conn, message, payload, out)
        elif (
            isinstance(payload, ActionMessage)
            and message.message_type is MessageType.ACTION_APPROVED
        ):
            self._apply_action(conn, message, payload, out)
        else:
            raise ValueError(f"ingestion does not handle {message.message_type.value}")

    def _start(
        self, conn: Connection, message: Envelope, cmd: StartSimulation, out: OutboxWriter
    ) -> None:
        gid = message.generation_id
        if repo.journal(conn, gid):
            return  # already started (the ledger normally catches this first)
        row = repo.generation(conn, gid)
        if row is None:
            raise ValueError("start command for an unknown generation")
        spec = ScenarioSpec.model_validate(row.spec)
        simulator = Simulator(spec, seed=row.seed)
        self.generation_id, self.simulator, self.next_sequence = gid, simulator, 1
        repo.journal_append(conn, gid, "start", {"scenario_id": spec.scenario_id, "seed": row.seed})
        events = simulator.run_script()
        repo.journal_append(conn, gid, "advance", {"until": simulator.end_of_script.isoformat()})
        self._publish(conn, message, cmd.command_id, events, out)

    def _advance(
        self, conn: Connection, message: Envelope, cmd: AdvanceSimulation, out: OutboxWriter
    ) -> None:
        simulator = self._simulator(message)
        events = simulator.run_until(cmd.until)
        repo.journal_append(
            conn, message.generation_id, "advance", {"until": cmd.until.isoformat()}
        )
        self._publish(conn, message, cmd.command_id, events, out)

    def _apply_action(
        self, conn: Connection, message: Envelope, fact: ActionMessage, out: OutboxWriter
    ) -> None:
        simulator = self._simulator(message)
        gid, action = message.generation_id, fact.action
        if repo.action_effect(conn, gid, action.action_id) is not None:
            return  # applied before; its actions.executed message is already in the outbox
        effect: str | None = None
        error: str | None = None
        step: int | None = None
        try:
            effect = simulator.apply_action(action.action_type.value, action.target)
            step = repo.journal_append(
                conn,
                gid,
                "apply_action",
                {
                    "action_id": action.action_id,
                    "action_type": action.action_type.value,
                    "target": action.target,
                },
            )
        except SimulationActionError as exc:
            error = str(exc)  # client-safe by contract
        repo.add_action_effect(
            conn,
            gid,
            action_id=action.action_id,
            action_type=action.action_type.value,
            target=action.target,
            journal_step=step,
            effect=effect,
            error=error,
            executed_at=simulator.now,
        )
        out.emit(
            Topic.ACTIONS_EXECUTED.value,
            action.incident_id,
            envelope(
                MessageType.ACTION_EXECUTED,
                ActionExecuted(
                    command_id=fact.command_id or "",
                    action_id=action.action_id,
                    executed_at=simulator.now,
                    effect=effect,
                    error=error,
                ),
                generation_id=gid,
                natural_key=action.action_id,
                correlation_id=message.correlation_id,
                produced_by=SERVICE,
            ),
        )

    # -------------------------------------------------------------- helpers

    def _simulator(self, message: Envelope) -> Simulator:
        if self.simulator is None or self.generation_id != message.generation_id:
            raise ValueError("no running simulation for this generation")
        return self.simulator

    def _publish(
        self,
        conn: Connection,
        message: Envelope,
        command_id: str,
        events: list[Event],
        out: OutboxWriter,
    ) -> None:
        simulator = self._simulator(message)
        gid = message.generation_id
        first = self.next_sequence
        numbered = [(first + i, e) for i, e in enumerate(events)]
        repo.add_events(conn, gid, numbered)
        for seq, event in numbered:
            out.emit(
                Topic.EVENTS_NORMALIZED.value,
                primary_key(event),
                envelope(
                    MessageType.EVENT,
                    EventMessage(sequence=seq, batch_id=command_id, event=event),
                    generation_id=gid,
                    natural_key=str(seq),
                    correlation_id=message.correlation_id,
                    produced_by=SERVICE,
                ),
            )
        last = first + len(events) - 1
        out.emit(
            Topic.EVENTS_NORMALIZED.value,
            "batch",
            envelope(
                MessageType.BATCH_END,
                BatchEnd(
                    batch_id=command_id,
                    command_id=command_id,
                    last_sequence=last,
                    sim_now=simulator.now,
                    event_count=len(events),
                ),
                generation_id=gid,
                natural_key=f"ingestion|{command_id}",
                correlation_id=message.correlation_id,
                produced_by=SERVICE,
            ),
        )
        self.next_sequence = last + 1
        repo.update_generation_clock(
            conn,
            gid,
            run_id=simulator.run_id,
            start_time=simulator.spec.start,
            sim_now=simulator.now,
            last_sequence=last,
        )
