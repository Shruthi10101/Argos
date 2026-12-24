"""Submitting commands to the pipeline and waiting for their outcome.

A command is one transaction: a ``command_results`` row (``pending``) and an outbox message,
committed together. The API's outbox relay publishes it; the investigation service (or, for a
start, the whole pipeline) completes the row. ``wait`` polls the row until it is no longer
pending or the timeout passes. A timeout does not cancel anything: the command may still
complete, and live updates will show it.

Used by the distributed API and by tools that drive the pipeline directly (the equivalence
harness, the benchmark), which pass development scenario variants the public API never lists.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable

from argos_api.platform import ServiceUnavailableError
from argos_ingestion.scenario import ScenarioSpec
from argos_messaging.envelope import (
    ApproveCommand,
    CreateActionCommand,
    MessageType,
    RejectCommand,
    StartSimulation,
    Topic,
    VerifyCommand,
    envelope,
)
from argos_observability.tracing import inject
from argos_storage import repositories as repo
from argos_storage.database import Database

SERVICE = "api"
TIMEOUT_MESSAGE = "the investigation pipeline did not respond in time; retry shortly"

Command = ApproveCommand | RejectCommand | CreateActionCommand | VerifyCommand


def new_id() -> str:
    return uuid.uuid4().hex


class PipelineClient:
    def __init__(
        self,
        db: Database,
        *,
        timeout: float = 120.0,
        poll_interval: float = 0.02,
        pump: Callable[[], object] | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.db = db
        self.timeout = timeout
        self.poll_interval = poll_interval
        self.pump = pump  # single-process pipeline: advance the workers while waiting
        self.sleep = sleep

    def start(
        self,
        spec: ScenarioSpec,
        seed: int,
        *,
        generation_id: str,
        command_id: str | None = None,
    ) -> repo.CommandResult:
        command_id = command_id or new_id()
        message = envelope(
            MessageType.START_SIMULATION,
            StartSimulation(command_id=command_id, scenario_id=spec.scenario_id, seed=seed),
            generation_id=generation_id,
            natural_key=command_id,
            correlation_id=command_id,
            produced_by=SERVICE,
        )
        with self.db.transaction() as conn:
            repo.create_generation(
                conn,
                generation_id,
                spec.scenario_id,
                seed,
                spec.model_dump(mode="json"),
                command_id,
            )
            repo.create_command(conn, command_id, generation_id, "start")
            repo.outbox_add(
                conn, SERVICE, Topic.SIMULATION_COMMANDS.value, generation_id, message, inject()
            )
        return self.wait(command_id)

    def submit(self, generation_id: str, kind: MessageType, command: Command) -> repo.CommandResult:
        key = getattr(command, "incident_id", None) or getattr(command, "action_id", None)
        message = envelope(
            kind,
            command,
            generation_id=generation_id,
            natural_key=command.command_id,
            correlation_id=command.command_id,
            produced_by=SERVICE,
        )
        with self.db.transaction() as conn:
            repo.create_command(conn, command.command_id, generation_id, kind.value)
            repo.outbox_add(
                conn, SERVICE, Topic.INVESTIGATION_COMMANDS.value, key, message, inject()
            )
        return self.wait(command.command_id)

    def wait(self, command_id: str) -> repo.CommandResult:
        deadline = time.monotonic() + self.timeout
        while True:
            if self.pump is not None:
                self.pump()
            with self.db.transaction() as conn:
                result = repo.command(conn, command_id)
            if result is not None and result.status != "pending":
                return result
            if time.monotonic() >= deadline:
                raise ServiceUnavailableError(TIMEOUT_MESSAGE)
            self.sleep(self.poll_interval)
