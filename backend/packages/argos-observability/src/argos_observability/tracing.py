"""OpenTelemetry tracing across HTTP and Kafka.

* ``configure_tracing`` installs a tracer provider for the service. With an OTLP endpoint
  (``OTEL_EXPORTER_OTLP_ENDPOINT``, e.g. Jaeger's ``http://jaeger:4318``) spans are exported in
  batches through a bounded queue; without one, spans are still created so trace IDs propagate
  and appear in logs, but nothing is exported.
* Context crosses process boundaries as W3C ``traceparent``/``tracestate`` headers: injected
  into HTTP responses' downstream messages and Kafka record headers (``inject``), extracted by
  the consumer (``extract``). Because messages leave through the outbox, the context is captured
  when the outbox row is written and published with the row, so the consumer's span is a child
  of the span that *decided* to send the message, not of the relay.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from opentelemetry import context, propagate, trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import ParentBasedTraceIdRatio
from opentelemetry.trace import Span, SpanKind, Status, StatusCode

_TRACER_NAME = "argos"


def configure_tracing(
    service: str, endpoint: str | None, sample_ratio: float = 1.0
) -> TracerProvider:
    provider = TracerProvider(
        resource=Resource.create({"service.name": service, "service.namespace": "argos"}),
        sampler=ParentBasedTraceIdRatio(sample_ratio),
    )
    if endpoint:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(
            BatchSpanProcessor(
                OTLPSpanExporter(endpoint=endpoint.rstrip("/") + "/v1/traces", timeout=5),
                max_queue_size=8192,
                max_export_batch_size=512,
            )
        )
    trace.set_tracer_provider(provider)
    return provider


def tracer() -> trace.Tracer:
    return trace.get_tracer(_TRACER_NAME)


def inject() -> dict[str, str]:
    """W3C trace headers for the current context (empty if there is no active span)."""
    carrier: dict[str, str] = {}
    propagate.inject(carrier)
    return carrier


def extract(headers: Mapping[str, str]) -> context.Context:
    return propagate.extract(dict(headers))


def current_trace_id() -> str | None:
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None


@contextmanager
def span(
    name: str,
    *,
    kind: SpanKind = SpanKind.INTERNAL,
    parent_headers: Mapping[str, str] | None = None,
    attributes: Mapping[str, Any] | None = None,
) -> Iterator[Span]:
    """A span, optionally continuing the trace carried by ``parent_headers``. Exceptions mark
    the span as an error (type only, no message) and propagate."""
    parent = extract(parent_headers) if parent_headers is not None else None
    with tracer().start_as_current_span(
        name,
        context=parent,
        kind=kind,
        attributes=dict(attributes or {}),
        record_exception=False,
    ) as current:
        try:
            yield current
        except Exception as exc:
            current.set_status(Status(StatusCode.ERROR, type(exc).__name__))
            current.set_attribute("error.type", type(exc).__name__)
            raise
