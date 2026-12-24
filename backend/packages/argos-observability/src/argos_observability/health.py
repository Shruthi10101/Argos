"""Liveness and readiness for worker processes, served with ``/metrics`` on one small port.

* **Liveness** (``/livez``): the processing loop has made progress (a heartbeat) within
  ``stall_seconds``. A wedged loop fails it, so the orchestrator restarts the container.
* **Readiness** (``/readyz``): every registered dependency check passed on its last run and the
  service is not backing off from a transient failure. Not-ready is not dead: a worker waiting
  for Postgres to come back stays alive and recovers on its own.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from argos_observability.metrics import READY, REGISTRY


class Health:
    def __init__(self, service: str, *, stall_seconds: float = 120.0) -> None:
        self.service = service
        self.stall_seconds = stall_seconds
        self._lock = threading.Lock()
        self._beat = time.monotonic()
        self._checks: dict[str, Callable[[], None]] = {}
        self._status: dict[str, str] = {}
        self._degraded: str | None = None
        self.started = False

    def heartbeat(self) -> None:
        with self._lock:
            self._beat = time.monotonic()

    def add_check(self, name: str, check: Callable[[], None]) -> None:
        self._checks[name] = check

    def degraded(self, reason: str | None) -> None:
        """Set (or clear, with None) a reason the service is not ready, e.g. backing off."""
        with self._lock:
            self._degraded = reason

    def run_checks(self) -> dict[str, str]:
        results: dict[str, str] = {}
        for name, check in self._checks.items():
            try:
                check()
                results[name] = "ok"
            except Exception as exc:
                results[name] = f"unavailable ({type(exc).__name__})"
        with self._lock:
            self._status = results
        return results

    def live(self) -> tuple[bool, dict[str, Any]]:
        with self._lock:
            age = time.monotonic() - self._beat
        return age <= self.stall_seconds, {"heartbeat_age_seconds": round(age, 1)}

    def ready(self) -> tuple[bool, dict[str, Any]]:
        checks = self.run_checks()
        with self._lock:
            degraded = self._degraded
        ok = self.started and degraded is None and all(v == "ok" for v in checks.values())
        READY.labels(self.service).set(1 if ok else 0)
        body: dict[str, Any] = {"started": self.started, "checks": checks}
        if degraded:
            body["degraded"] = degraded
        return ok, body


def serve(health: Health, port: int, host: str = "0.0.0.0") -> ThreadingHTTPServer:  # noqa: S104
    """Serve /livez, /readyz and /metrics in a daemon thread (containers bind all interfaces;
    the port is not published outside the Compose network except where configured)."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - http.server API
            if self.path == "/metrics":
                self._send(200, generate_latest(REGISTRY), CONTENT_TYPE_LATEST)
                return
            if self.path in ("/livez", "/readyz"):
                ok, body = health.live() if self.path == "/livez" else health.ready()
                payload = json.dumps({"status": "ok" if ok else "unavailable", **body})
                self._send(200 if ok else 503, payload.encode(), "application/json")
                return
            self._send(404, b'{"detail":"not found"}', "application/json")

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # probes are frequent; request logs would drown the service's own logs

    server = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=server.serve_forever, name="health", daemon=True).start()
    return server
