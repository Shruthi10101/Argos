"""Kafka adapter for the broker port (confluent-kafka / librdkafka).

Producer settings give per-partition ordering without duplicates from producer retries:
``enable.idempotence`` (implies ``acks=all`` and bounded in-flight requests). That is *not*
exactly-once delivery end to end: a producer that crashes after Kafka stored a record but before
the outbox row was marked published will send it again. Consumers deduplicate by message ID in
the same database transaction as their effects (argos_pipeline.runtime).

Consumers never auto-commit: offsets are committed after the database transaction that recorded
the batch's effects, so a crash in between redelivers the batch (at-least-once).
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from confluent_kafka import (
    Consumer as _KafkaConsumer,
)
from confluent_kafka import (
    KafkaError,
    KafkaException,
    TopicPartition,
)
from confluent_kafka import (
    Producer as _KafkaProducer,
)
from confluent_kafka.admin import AdminClient, NewTopic

from argos_messaging.broker import BrokerUnavailableError, Record
from argos_messaging.retry import register_transient

log = logging.getLogger(__name__)

register_transient(KafkaException)


@dataclass(frozen=True)
class TopicSpec:
    name: str
    partitions: int = 1
    replication_factor: int = 1
    config: tuple[tuple[str, str], ...] = ()


class KafkaBroker:
    def __init__(self, bootstrap_servers: str, *, extra: dict[str, Any] | None = None) -> None:
        self.bootstrap_servers = bootstrap_servers
        self._extra = dict(extra or {})

    def _base(self, client_id: str) -> dict[str, Any]:
        return {"bootstrap.servers": self.bootstrap_servers, "client.id": client_id, **self._extra}

    def producer(self, client_id: str) -> KafkaProducer:
        return KafkaProducer(self._base(client_id))

    def consumer(self, group: str, topics: Iterable[str], client_id: str) -> KafkaConsumer:
        return KafkaConsumer(self._base(client_id), group, list(topics))

    def ping(self, timeout: float) -> None:
        try:
            AdminClient(self._base("argos-ping")).list_topics(timeout=timeout)
        except KafkaException as exc:
            raise BrokerUnavailableError("kafka unreachable") from exc

    def ensure_topics(self, specs: Iterable[TopicSpec], timeout: float = 30.0) -> list[str]:
        """Create missing topics; returns the names created. Existing topics are left as they
        are (changing partition counts of a live topic is an explicit operation, not a side
        effect of starting a service)."""
        admin = AdminClient(self._base("argos-admin"))
        new = [
            NewTopic(
                s.name,
                num_partitions=s.partitions,
                replication_factor=s.replication_factor,
                config=dict(s.config),
            )
            for s in specs
        ]
        created: list[str] = []
        for name, future in admin.create_topics(new, operation_timeout=timeout).items():
            try:
                future.result()
                created.append(name)
            except KafkaException as exc:
                if exc.args and exc.args[0].code() == KafkaError.TOPIC_ALREADY_EXISTS:
                    continue
                raise
        return created


class KafkaProducer:
    def __init__(self, config: dict[str, Any]) -> None:
        self._producer = _KafkaProducer(
            {
                **config,
                "enable.idempotence": True,
                "acks": "all",
                "linger.ms": 5,
                "compression.type": "lz4",
                "message.max.bytes": 2_000_000,
            }
        )
        self._errors: list[str] = []

    def _on_delivery(self, err: Any, _msg: Any) -> None:
        if err is not None:
            self._errors.append(str(err.code()))

    def produce(self, topic: str, key: str | None, value: bytes, headers: dict[str, str]) -> None:
        while True:
            try:
                self._producer.produce(
                    topic,
                    key=key.encode() if key is not None else None,
                    value=value,
                    headers=[(k, v.encode()) for k, v in headers.items()],
                    on_delivery=self._on_delivery,
                )
                return
            except BufferError:
                # Local queue full: serve delivery callbacks to make room (bounded memory).
                self._producer.poll(0.5)

    def flush(self, timeout: float) -> None:
        remaining = self._producer.flush(timeout)
        errors, self._errors = self._errors, []
        if remaining:
            raise BrokerUnavailableError(f"{remaining} records not acknowledged within {timeout}s")
        if errors:
            raise BrokerUnavailableError(f"delivery failed ({', '.join(sorted(set(errors)))})")

    def close(self) -> None:
        self._producer.flush(5)


def _text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else value.decode()


def _headers(raw: Any) -> dict[str, str]:
    """Record headers as text. librdkafka returns a list of (name, value) pairs."""
    result: dict[str, str] = {}
    for item in raw or []:
        name, value = item[0], item[1]
        result[_text(name)] = _text(value)
    return result


class KafkaConsumer:
    def __init__(self, config: dict[str, Any], group: str, topics: list[str]) -> None:
        self._consumer = _KafkaConsumer(
            {
                **config,
                "group.id": group,
                "enable.auto.commit": False,
                "auto.offset.reset": "earliest",
                # A batch must finish within this, or the group reassigns its partitions.
                "max.poll.interval.ms": 300_000,
                "session.timeout.ms": 15_000,
                "fetch.message.max.bytes": 2_000_000,
            }
        )
        self._consumer.subscribe(topics)

    def poll_batch(self, max_records: int, timeout: float) -> list[Record]:
        try:
            messages = self._consumer.consume(num_messages=max_records, timeout=timeout)
        except KafkaException as exc:
            raise BrokerUnavailableError("kafka consume failed") from exc
        records: list[Record] = []
        for msg in messages:
            err = msg.error()
            if err is not None:
                if err.code() == KafkaError._PARTITION_EOF:
                    continue
                if err.retriable() or err.code() == KafkaError._TRANSPORT:
                    raise BrokerUnavailableError(f"kafka error {err.code()}")
                raise KafkaException(err)
            raw_key, value = msg.key(), msg.value()
            topic, partition, offset = msg.topic(), msg.partition(), msg.offset()
            if topic is None or partition is None or offset is None:
                continue
            records.append(
                Record(
                    topic=topic,
                    partition=partition,
                    offset=offset,
                    key=_text(raw_key) if raw_key is not None else None,
                    value=value.encode() if isinstance(value, str) else (value or b""),
                    headers=_headers(msg.headers()),
                    timestamp_ms=msg.timestamp()[1],
                )
            )
        return records

    def commit(self, records: Iterable[Record]) -> None:
        highest: dict[tuple[str, int], int] = {}
        for r in records:
            slot = (r.topic, r.partition)
            highest[slot] = max(highest.get(slot, -1), r.offset)
        if not highest:
            return
        offsets = [TopicPartition(t, p, o + 1) for (t, p), o in sorted(highest.items())]
        try:
            self._consumer.commit(offsets=offsets, asynchronous=False)
        except KafkaException as exc:
            raise BrokerUnavailableError("kafka commit failed") from exc

    def lag(self) -> dict[tuple[str, int], int]:
        result: dict[tuple[str, int], int] = {}
        try:
            assigned = self._consumer.assignment()
            committed = self._consumer.committed(assigned, timeout=5)
            for tp in committed:
                low, high = self._consumer.get_watermark_offsets(tp, timeout=5, cached=False)
                position = tp.offset if tp.offset >= 0 else low
                result[(tp.topic, tp.partition)] = max(0, high - position)
        except KafkaException:
            log.warning("consumer lag unavailable", extra={"error_type": "KafkaException"})
        return result

    def close(self) -> None:
        self._consumer.close()
