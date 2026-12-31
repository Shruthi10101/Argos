"""Envelope validation, deterministic IDs, retry policy and broker semantics."""

from __future__ import annotations

import json
import os
import random
import uuid
from typing import Any

import pytest
from argos_messaging.broker import BrokerUnavailableError, InMemoryBroker
from argos_messaging.envelope import (
    HEADER_SCHEMA,
    MessageType,
    SchemaError,
    StartSimulation,
    decode,
    encode,
    envelope,
    headers_for,
    message_id_for,
)
from argos_messaging.retry import RetryPolicy, is_transient, retry_transient

KAFKA = os.environ.get("ARGOS_TEST_KAFKA_BOOTSTRAP")


def _message(n: int = 1) -> Any:
    return envelope(
        MessageType.START_SIMULATION,
        StartSimulation(command_id=f"c{n}", scenario_id="s", seed=n),
        generation_id="g",
        natural_key=f"c{n}",
        correlation_id="c",
        produced_by="test",
    )


def test_message_ids_are_deterministic_and_distinct() -> None:
    assert _message(1).message_id == _message(1).message_id
    assert _message(1).message_id != _message(2).message_id
    assert message_id_for(MessageType.EVENT, "g", "1") != message_id_for(
        MessageType.EVENT, "h", "1"
    )


def test_round_trip_and_headers() -> None:
    message = _message()
    headers = headers_for(message, {"traceparent": "00-abc-def-01", "other": "dropped"})
    assert headers[HEADER_SCHEMA] == "1" and "other" not in headers
    assert decode(encode(message), headers) == message


def test_origin_header_survives_and_trace_headers_pass_through() -> None:
    from argos_messaging.envelope import HEADER_ORIGIN

    headers = headers_for(_message(), {"traceparent": "00-abc-def-01", HEADER_ORIGIN: "1700"})
    assert headers["traceparent"] == "00-abc-def-01" and headers[HEADER_ORIGIN] == "1700"


@pytest.mark.parametrize(
    "value",
    [b"not json", b"[]", b'{"schema_version": 2}', json.dumps({"schema_version": 1}).encode()],
)
def test_invalid_records_are_schema_errors(value: bytes) -> None:
    with pytest.raises(SchemaError):
        decode(value)


def test_unknown_schema_version_header_is_refused() -> None:
    with pytest.raises(SchemaError):
        decode(encode(_message()), {HEADER_SCHEMA: "9"})


def test_payload_must_match_message_type() -> None:
    raw = json.loads(encode(_message()))
    raw["message_type"] = "event.normalized"
    with pytest.raises(SchemaError):
        decode(json.dumps(raw).encode())
    with pytest.raises(TypeError):
        envelope(
            MessageType.EVENT,
            StartSimulation(command_id="c", scenario_id="s", seed=1),
            generation_id="g",
            natural_key="k",
            correlation_id="c",
            produced_by="t",
        )


def test_backoff_is_bounded_full_jitter() -> None:
    policy = RetryPolicy(base_delay=0.1, max_delay=1.0, rng=random.Random(1))  # noqa: S311 - retry jitter
    delays = [policy.delay(n) for n in range(1, 12)]
    assert all(0 <= d <= 1.0 for d in delays)
    assert max(policy.delay(1) for _ in range(50)) <= 0.1


def test_retry_transient_retries_only_transient_failures() -> None:
    calls: list[int] = []

    def flaky() -> str:
        calls.append(1)
        if len(calls) < 3:
            raise ConnectionError("down")
        return "ok"

    slept: list[float] = []
    result = retry_transient(
        flaky,
        policy=RetryPolicy(rng=random.Random(0)),  # noqa: S311
        sleep=slept.append,
        should_stop=lambda: False,
    )
    assert result == "ok" and len(calls) == 3 and len(slept) == 2
    with pytest.raises(ValueError):
        retry_transient(
            lambda: (_ for _ in ()).throw(ValueError("bad")),
            policy=RetryPolicy(),
            sleep=slept.append,
            should_stop=lambda: False,
        )
    assert is_transient(RuntimeError("wrapped")) is False
    try:
        try:
            raise ConnectionError("db")
        except ConnectionError as inner:
            raise RuntimeError("outer") from inner
    except RuntimeError as exc:
        assert is_transient(exc)


def test_in_memory_broker_redelivers_uncommitted_records() -> None:
    broker = InMemoryBroker()
    producer = broker.producer("p")
    for n in range(5):
        producer.produce("t", "k", str(n).encode(), {})
    producer.flush(1)
    consumer = broker.consumer("g", ["t"], "c1")
    first = consumer.poll_batch(3, 0)
    assert [r.value for r in first] == [b"0", b"1", b"2"]
    consumer.commit(first[:2])
    consumer.close()  # crash: record 2 was read but not committed
    again = broker.consumer("g", ["t"], "c2").poll_batch(10, 0)
    assert [r.value for r in again] == [b"2", b"3", b"4"]
    assert broker.consumer("other", ["t"], "c3").poll_batch(10, 0)[0].value == b"0"


def test_in_memory_broker_keeps_key_order_across_partitions() -> None:
    broker = InMemoryBroker(default_partitions=4)
    producer = broker.producer("p")
    for n in range(40):
        producer.produce("t", f"key-{n % 3}", str(n).encode(), {})
    producer.flush(1)
    by_key: dict[str, list[int]] = {}
    for record in broker.records("t"):
        by_key.setdefault(record.key or "", []).append(int(record.value))
    for values in by_key.values():
        assert values == sorted(values)
    assert len({r.partition for r in broker.records("t") if r.key == "key-0"}) == 1


def test_in_memory_broker_outage_is_transient() -> None:
    broker = InMemoryBroker()
    broker.set_available(False)
    with pytest.raises(BrokerUnavailableError) as raised:
        broker.consumer("g", ["t"], "c").poll_batch(1, 0)
    assert is_transient(raised.value)
    producer = broker.producer("p")
    producer.produce("t", None, b"x", {})
    with pytest.raises(BrokerUnavailableError):
        producer.flush(1)
    broker.set_available(True)
    producer.flush(1)
    assert len(broker.records("t")) == 1


@pytest.mark.skipif(not KAFKA, reason="ARGOS_TEST_KAFKA_BOOTSTRAP not set")
@pytest.mark.integration
@pytest.mark.enable_socket
def test_kafka_adapter_honours_the_broker_contract() -> None:
    from argos_messaging.kafka import KafkaBroker, TopicSpec

    assert KAFKA is not None
    broker = KafkaBroker(KAFKA)
    topic = f"contract-{uuid.uuid4().hex[:8]}"
    broker.ensure_topics([TopicSpec(topic)])
    producer = broker.producer("contract")
    for n in range(5):
        producer.produce(topic, "k", str(n).encode(), {"h": str(n)})
    producer.flush(10)
    group = f"g-{uuid.uuid4().hex[:8]}"
    consumer = broker.consumer(group, [topic], "c1")
    got: list[Any] = []
    for _ in range(30):
        got += consumer.poll_batch(10, 1.0)
        if len(got) >= 3:
            break
    assert [r.value for r in got[:3]] == [b"0", b"1", b"2"]
    assert got[0].headers["h"] == "0"
    consumer.commit(got[:2])
    consumer.close()
    again = broker.consumer(group, [topic], "c2")
    redelivered: list[Any] = []
    for _ in range(30):
        redelivered += again.poll_batch(10, 1.0)
        if len(redelivered) >= 3:
            break
    assert [r.value for r in redelivered] == [b"2", b"3", b"4"]
    again.close()


def test_namespaced_broker_isolates_topics_and_groups_and_hides_the_prefix() -> None:
    from argos_messaging.broker import InMemoryBroker, NamespacedBroker

    inner = InMemoryBroker()
    a, b = NamespacedBroker(inner, "run-a."), NamespacedBroker(inner, "run-b.")
    producer = a.producer("p")
    producer.produce("events.normalized", "k", b"1", {})
    producer.flush(1)
    assert [r.value for r in inner.records("run-a.events.normalized")] == [b"1"]
    assert b.consumer("g", ["events.normalized"], "c").poll_batch(10, 0) == []
    consumer = a.consumer("g", ["events.normalized"], "c")
    [record] = consumer.poll_batch(10, 0)
    assert record.topic == "events.normalized" and record.value == b"1"
    consumer.commit([record])
    assert inner.committed("run-a.g", "run-a.events.normalized", 0) == 1
    assert consumer.lag() == {("events.normalized", 0): 0}
