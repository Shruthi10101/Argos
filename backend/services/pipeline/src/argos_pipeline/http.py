"""HTTP observability for the API service: spans, metrics, correlation IDs and probes.

* Every request gets a server span that continues an incoming ``traceparent`` and returns
  ``traceparent`` and ``X-Correlation-ID`` in the response, so a UI action can be found in the
  trace viewer and the logs.
* Metrics are labelled by route *template* (``/api/incidents/{incident_id}``), never by the
  concrete path, to keep cardinality bounded.
* ``/livez``, ``/readyz`` and ``/metrics`` are added to the app.
"""

from __future__ import annotations

import re
import time
import uuid
from typing import Any

from argos_observability import metrics as m
from argos_observability.health import Health
from argos_observability.logs import correlation_id
from argos_observability.tracing import inject, span
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from opentelemetry.trace import SpanKind
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

_CORRELATION_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_UNTRACED = {"/livez", "/readyz", "/metrics", "/health"}


def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    return path if isinstance(path, str) else "unmatched"


def install_http_observability(app: FastAPI, health: Health) -> None:
    @app.middleware("http")
    async def observe(request: Request, call_next: Any) -> Response:
        if request.url.path in _UNTRACED:
            response: Response = await call_next(request)
            return response
        incoming = request.headers.get("x-correlation-id", "")
        cid = incoming if _CORRELATION_RE.match(incoming) else uuid.uuid4().hex
        token = correlation_id.set(cid)
        started = time.perf_counter()
        status = 500
        try:
            with span(
                f"HTTP {request.method}",
                kind=SpanKind.SERVER,
                parent_headers=dict(request.headers),
                attributes={"http.request.method": request.method, "argos.correlation_id": cid},
            ) as current:
                response = await call_next(request)
                status = response.status_code
                template = _route_template(request)
                current.update_name(f"HTTP {request.method} {template}")
                current.set_attribute("http.route", template)
                current.set_attribute("http.response.status_code", status)
                response.headers["X-Correlation-ID"] = cid
                for name, value in inject().items():
                    response.headers[name] = value
                return response  # type: ignore[no-any-return]
        finally:
            template = _route_template(request)
            m.HTTP_REQUESTS.labels(template, request.method, str(status)).inc()
            m.HTTP_SECONDS.labels(template, request.method).observe(time.perf_counter() - started)
            correlation_id.reset(token)

    @app.get("/livez", include_in_schema=False)
    def livez() -> JSONResponse:
        ok, body = health.live()
        return JSONResponse({"status": "ok" if ok else "unavailable", **body}, 200 if ok else 503)

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> JSONResponse:
        ok, body = health.ready()
        return JSONResponse({"status": "ok" if ok else "unavailable", **body}, 200 if ok else 503)

    @app.get("/metrics", include_in_schema=False)
    def metrics() -> Response:
        return Response(generate_latest(m.REGISTRY), media_type=CONTENT_TYPE_LATEST)
