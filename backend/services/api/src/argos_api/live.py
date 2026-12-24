"""Live incident updates for the UI: an update feed and its Server-Sent Events stream.

The feed is a bounded, in-memory ring of ``Update(revision, generation_id, incident_id, kind)``
with strictly increasing revisions. The in-process platform publishes to it directly; the
distributed API fills it from PostgreSQL's ``updates`` table (one poller per process).

The stream (``GET /api/live``) is resumable:

* the first event is ``hello`` with the current revision and active generation, so a client
  (re)connecting fetches a fresh snapshot and then applies updates after that revision;
* each update is an SSE event with ``id: <revision>``, so the browser's EventSource sends
  ``Last-Event-ID`` when it reconnects and the stream resumes after it;
* if the requested revision has already left the ring, the stream sends ``resync`` and the
  client reloads its snapshot instead of missing updates;
* a ``: keepalive`` comment every ``keepalive`` seconds lets clients and proxies detect dead
  connections, and each stream ends after ``max_seconds`` (clients reconnect and resume), so a
  stream never holds server resources indefinitely. Concurrent streams are capped; beyond the
  cap the endpoint answers 503 and the client retries with backoff.

Updates say *what* changed, never the data: clients refetch through the normal endpoints, which
apply the same generation and consistency rules as every other read.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import deque
from collections.abc import AsyncIterator, Callable
from dataclasses import asdict, dataclass

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask

MAX_STREAMS = 32
RING_SIZE = 10_000


@dataclass(frozen=True)
class Update:
    revision: int
    generation_id: str
    incident_id: str | None
    # "simulation" (run started or clock advanced) | "incident" | "graph" (distributed only: the
    # graph projection advanced, so a view flagged consistent=false can refetch)
    kind: str


class LiveFeed:
    def __init__(self, size: int = RING_SIZE) -> None:
        self._ring: deque[Update] = deque(maxlen=size)
        self._lock = threading.Lock()
        self._revision = 0
        self._oldest_dropped = 0  # highest revision that has left the ring

    @property
    def revision(self) -> int:
        with self._lock:
            return self._revision

    def publish(self, generation_id: str, kind: str, incident_ids: list[str] | None = None) -> None:
        """Append updates with new revisions (in-process platform)."""
        with self._lock:
            for incident_id in incident_ids if incident_ids else [None]:
                self._revision += 1
                self._push(Update(self._revision, generation_id, incident_id, kind))

    def advance_to(self, revision: int) -> None:
        """Start numbering after ``revision`` (the distributed API's starting point)."""
        with self._lock:
            if revision > self._revision:
                self._revision = revision
                self._oldest_dropped = revision

    def append(self, update: Update) -> None:
        """Append an update with an externally assigned revision (distributed API poller)."""
        with self._lock:
            if update.revision <= self._revision:
                return
            self._revision = update.revision
            self._push(update)

    def _push(self, update: Update) -> None:
        if len(self._ring) == self._ring.maxlen:
            self._oldest_dropped = self._ring[0].revision
        self._ring.append(update)

    def since(self, revision: int) -> tuple[list[Update], bool]:
        """Updates after ``revision``; the flag is False if some were already dropped."""
        with self._lock:
            complete = revision >= self._oldest_dropped
            return [u for u in self._ring if u.revision > revision], complete


def _sse(event: str, data: dict[str, object], event_id: int | None = None) -> str:
    lines = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    lines.append(f"data: {json.dumps(data, separators=(',', ':'))}")
    return "\n".join(lines) + "\n\n"


class _StreamSlots:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.open = 0
        self._lock = threading.Lock()

    def acquire(self) -> bool:
        with self._lock:
            if self.open >= self.limit:
                return False
            self.open += 1
            return True

    def release(self) -> None:
        with self._lock:
            self.open -= 1


def create_live_router(
    get_feed: Callable[[], LiveFeed],
    get_generation: Callable[[], str | None],
    *,
    max_streams: int = MAX_STREAMS,
    poll_interval: float = 0.25,
    keepalive: float = 15.0,
    on_open: Callable[[int], None] | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/api", tags=["live"])
    slots = _StreamSlots(max_streams)

    @router.get(
        "/live",
        response_class=StreamingResponse,
        responses={
            200: {"content": {"text/event-stream": {}}, "description": "SSE stream"},
            503: {"description": "Too many open live streams; retry with backoff."},
        },
    )
    async def live(
        request: Request, after: int | None = None, max_seconds: float = 300.0
    ) -> StreamingResponse:
        """Server-Sent Events: ``hello``, then ``update`` per change, ``resync`` if the client
        fell too far behind. Resume with ``Last-Event-ID`` (or ``after``)."""
        header = request.headers.get("last-event-id")
        resume = after
        if header is not None and header.isdigit():
            resume = int(header)
        if not slots.acquire():
            raise HTTPException(status_code=503, detail="too many live streams; retry shortly")
        feed = get_feed()
        duration = min(max(max_seconds, 0.5), 300.0)
        released = threading.Event()

        def release() -> None:
            # Runs from the generator's finally and from the response's background task (which
            # also runs if the client vanished before the generator started); once only.
            if not released.is_set():
                released.set()
                slots.release()
                if on_open is not None:
                    on_open(slots.open)

        if on_open is not None:
            on_open(slots.open)

        async def stream() -> AsyncIterator[str]:
            try:
                cursor = feed.revision if resume is None else resume
                yield "retry: 2000\n\n"
                yield _sse("hello", {"revision": feed.revision, "generation_id": get_generation()})
                if cursor > feed.revision:
                    # The client saw revisions this feed never issued: the API restarted (the
                    # feed is per process). Its view may be missing changes; make it reload.
                    cursor = feed.revision
                    yield _sse("resync", {"revision": cursor, "generation_id": get_generation()})
                deadline = time.monotonic() + duration
                last_sent = time.monotonic()
                while time.monotonic() < deadline:
                    if await request.is_disconnected():
                        return
                    updates, complete = feed.since(cursor)
                    if not complete:
                        cursor = feed.revision
                        yield _sse(
                            "resync", {"revision": cursor, "generation_id": get_generation()}
                        )
                        last_sent = time.monotonic()
                        continue
                    for update in updates:
                        cursor = update.revision
                        yield _sse("update", asdict(update), update.revision)
                        last_sent = time.monotonic()
                    if time.monotonic() - last_sent >= keepalive:
                        yield ": keepalive\n\n"
                        last_sent = time.monotonic()
                    await asyncio.sleep(poll_interval)
            finally:
                release()

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
            background=BackgroundTask(release),
        )

    return router
