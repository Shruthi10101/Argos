"""The broker port and an in-memory adapter with Kafka's delivery semantics.

The port is the small part of Kafka the services use: keyed produce with headers, consumer
groups that read partitions in order from their last committed offset, explicit commits, and lag.
``InMemoryBroker`` implements it for deterministic tests and the single-process pipeline:

* records are appended to partitions chosen by a stable hash of the key (CRC32), so a key's
  records stay in order, as with Kafka's default partitioner for a fixed partition count;
* a consumer starts at its group's committed offset, so anything read but not committed is
  delivered again after a "crash" (closing the consumer without committing): at-least-once;
* faults can be injected: the broker can be made unavailable, and produce calls can fail.

The Kafka adapter (``argos_messaging.kafka``) implements the same port over confluent-kafka.
"""

from __future__ import annotations

import threading
import time
import zlib
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Protocol


class BrokerUnavailableError(ConnectionError):
    """The broker cannot be reached. Transient: callers back off and retry."""


@dataclass(frozen=True)
class Record:
    topic: str
    partition: int
    offset: int
    key: str | None
    value: bytes
    headers: dict[str, str] = field(default_factory=dict)
    timestamp_ms: int = 0


class Producer(Protocol):
    def produce(self, topic: str, key: str | None, value: bytes, headers: dict[str, str]) -> None:
        """Queue a record. Delivery is confirmed only by ``flush``."""
        ...

    def flush(self, timeout: float) -> None:
        """Block until queued records are acknowledged; raise if any were not."""
        ...

    def close(self) -> None: ...


class Consumer(Protocol):
    def poll_batch(self, max_records: int, timeout: float) -> list[Record]:
        """Up to ``max_records`` records in partition order; empty after ``timeout`` seconds."""
        ...

    def commit(self, records: Iterable[Record]) -> None:
        """Commit the position after the highest offset per partition among ``records``."""
        ...

    def lag(self) -> dict[tuple[str, int], int]:
        """Records not yet committed, per (topic, partition) assigned to this consumer."""
        ...

    def close(self) -> None:
        """Leave the group without committing anything further."""
        ...


class Broker(Protocol):
    def producer(self, client_id: str) -> Producer: ...

    def consumer(self, group: str, topics: Iterable[str], client_id: str) -> Consumer: ...

    def ping(self, timeout: float) -> None:
        """Raise ``BrokerUnavailableError`` if the broker cannot be reached."""
        ...


def partition_for(key: str | None, partitions: int, counter: int = 0) -> int:
    """Stable key -> partition mapping; keyless records are spread round-robin."""
    if key is None:
        return counter % partitions
    return zlib.crc32(key.encode()) % partitions


class InMemoryBroker:
    def __init__(self, partitions: dict[str, int] | None = None, default_partitions: int = 1):
        self._partitions_per_topic = dict(partitions or {})
        self._default_partitions = default_partitions
        self._logs: dict[str, list[list[Record]]] = {}
        self._committed: dict[tuple[str, str, int], int] = {}
        self._cond = threading.Condition()
        self._counter = 0
        self.available = True
        self.fail_produces = 0  # the next N produce calls raise BrokerUnavailableError

    # -------------------------------------------------------------- introspection (tests)

    def _log(self, topic: str) -> list[list[Record]]:
        if topic not in self._logs:
            count = self._partitions_per_topic.get(topic, self._default_partitions)
            self._logs[topic] = [[] for _ in range(count)]
        return self._logs[topic]

    def records(self, topic: str) -> list[Record]:
        with self._cond:
            return [r for part in self._log(topic) for r in part]

    def committed(self, group: str, topic: str, partition: int = 0) -> int:
        with self._cond:
            return self._committed.get((group, topic, partition), 0)

    def set_available(self, available: bool) -> None:
        with self._cond:
            self.available = available
            self._cond.notify_all()

    # -------------------------------------------------------------- port

    def ping(self, timeout: float) -> None:
        if not self.available:
            raise BrokerUnavailableError("broker unavailable")

    def producer(self, client_id: str) -> InMemoryProducer:
        return InMemoryProducer(self)

    def consumer(self, group: str, topics: Iterable[str], client_id: str) -> InMemoryConsumer:
        return InMemoryConsumer(self, group, list(topics))

    def _append(self, topic: str, key: str | None, value: bytes, headers: dict[str, str]) -> None:
        with self._cond:
            if not self.available:
                raise BrokerUnavailableError("broker unavailable")
            if self.fail_produces > 0:
                self.fail_produces -= 1
                raise BrokerUnavailableError("injected produce failure")
            log = self._log(topic)
            self._counter += 1
            index = partition_for(key, len(log), self._counter)
            part = log[index]
            part.append(
                Record(
                    topic=topic,
                    partition=index,
                    offset=len(part),
                    key=key,
                    value=value,
                    headers=dict(headers),
                    timestamp_ms=int(time.time() * 1000),
                )
            )
            self._cond.notify_all()


class InMemoryProducer:
    def __init__(self, broker: InMemoryBroker) -> None:
        self._broker = broker
        self._pending: list[tuple[str, str | None, bytes, dict[str, str]]] = []

    def produce(self, topic: str, key: str | None, value: bytes, headers: dict[str, str]) -> None:
        self._pending.append((topic, key, value, headers))

    def flush(self, timeout: float) -> None:
        # Records are appended in order; a failure leaves the rest queued (like librdkafka,
        # which retries them), so a later flush can deliver them. Callers treat an exception as
        # "not acknowledged" and must tolerate redelivery of anything already appended.
        while self._pending:
            topic, key, value, headers = self._pending[0]
            self._broker._append(topic, key, value, headers)
            self._pending.pop(0)

    def close(self) -> None:
        self._pending.clear()


class InMemoryConsumer:
    def __init__(self, broker: InMemoryBroker, group: str, topics: list[str]) -> None:
        self._broker = broker
        self._group = group
        self._topics = topics
        self._closed = False
        with broker._cond:
            self._position = {
                (t, p): broker._committed.get((group, t, p), 0)
                for t in topics
                for p in range(len(broker._log(t)))
            }

    def poll_batch(self, max_records: int, timeout: float) -> list[Record]:
        broker = self._broker
        deadline = time.monotonic() + timeout
        with broker._cond:
            while True:
                if self._closed:
                    return []
                if not broker.available:
                    raise BrokerUnavailableError("broker unavailable")
                batch: list[Record] = []
                for (topic, partition), position in sorted(self._position.items()):
                    part = broker._log(topic)[partition]
                    take = part[position : position + (max_records - len(batch))]
                    batch.extend(take)
                    if len(batch) >= max_records:
                        break
                if batch:
                    for record in batch:
                        self._position[(record.topic, record.partition)] = record.offset + 1
                    return batch
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                broker._cond.wait(remaining)

    def commit(self, records: Iterable[Record]) -> None:
        broker = self._broker
        with broker._cond:
            if not broker.available:
                raise BrokerUnavailableError("broker unavailable")
            for record in records:
                slot = (self._group, record.topic, record.partition)
                broker._committed[slot] = max(broker._committed.get(slot, 0), record.offset + 1)

    def lag(self) -> dict[tuple[str, int], int]:
        broker = self._broker
        with broker._cond:
            return {
                (t, p): len(broker._log(t)[p]) - broker._committed.get((self._group, t, p), 0)
                for (t, p) in self._position
            }

    def close(self) -> None:
        with self._broker._cond:
            self._closed = True
            self._broker._cond.notify_all()


class NamespacedBroker:
    """Any ``Broker`` with every topic and consumer group name prefixed by ``namespace``.

    For tests and benchmarks that share one real Kafka cluster: each run gets its own topics,
    groups and committed offsets, so runs cannot consume each other's records. Records handed to
    callers carry the unprefixed topic name; nothing above the broker sees the prefix."""

    def __init__(self, inner: Broker, namespace: str) -> None:
        self.inner = inner
        self.namespace = namespace

    def topic(self, name: str) -> str:
        return f"{self.namespace}{name}"

    def producer(self, client_id: str) -> Producer:
        return _NamespacedProducer(self, self.inner.producer(client_id))

    def consumer(self, group: str, topics: Iterable[str], client_id: str) -> Consumer:
        inner = self.inner.consumer(self.topic(group), [self.topic(t) for t in topics], client_id)
        return _NamespacedConsumer(self, inner)

    def ping(self, timeout: float) -> None:
        self.inner.ping(timeout)


class _NamespacedProducer:
    def __init__(self, broker: NamespacedBroker, inner: Producer) -> None:
        self._broker = broker
        self._inner = inner

    def produce(self, topic: str, key: str | None, value: bytes, headers: dict[str, str]) -> None:
        self._inner.produce(self._broker.topic(topic), key, value, headers)

    def flush(self, timeout: float) -> None:
        self._inner.flush(timeout)

    def close(self) -> None:
        self._inner.close()


class _NamespacedConsumer:
    def __init__(self, broker: NamespacedBroker, inner: Consumer) -> None:
        self._broker = broker
        self._inner = inner
        self._prefix = broker.namespace

    def _strip(self, topic: str) -> str:
        return topic[len(self._prefix) :] if topic.startswith(self._prefix) else topic

    def poll_batch(self, max_records: int, timeout: float) -> list[Record]:
        return [
            replace(r, topic=self._strip(r.topic))
            for r in self._inner.poll_batch(max_records, timeout)
        ]

    def commit(self, records: Iterable[Record]) -> None:
        self._inner.commit([replace(r, topic=self._broker.topic(r.topic)) for r in records])

    def lag(self) -> dict[tuple[str, int], int]:
        return {(self._strip(t), p): n for (t, p), n in self._inner.lag().items()}

    def close(self) -> None:
        self._inner.close()
