"""Live incident updates: the feed, the SSE stream's resume and resync rules, and both publishers.

The UI relies on these rules for reconnection (frontend/src/investigation/useLive.ts): after a
reconnect the stream either replays every update the client missed or tells it to ``resync``
(reload its snapshot); it never silently skips updates.
"""

from __future__ import annotations

import json
from typing import Any

from argos_api.live import LiveFeed, Update, create_live_router
from argos_api.platform import Platform
from argos_pipeline.local import LocalCluster
from argos_storage.database import Database
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.pipeline.conftest import app_for, generation_counter, http


def events(body: str) -> list[tuple[str, Any, str | None]]:
    """(event, data, id) for each SSE event in ``body``; comments and retry lines skipped."""
    out = []
    for block in body.split("\n\n"):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if line.startswith(":") or ":" not in line:
                continue
            key, _, value = line.partition(":")
            fields[key] = value.strip()
        if "event" in fields:
            out.append((fields["event"], json.loads(fields["data"]), fields.get("id")))
    return out


def stream(client: TestClient, query: str = "", headers: dict[str, str] | None = None) -> list:
    sep = "&" if query else ""
    with client.stream(
        "GET", f"/api/live?max_seconds=0.5{sep}{query}", headers=headers or {}
    ) as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        return events(response.read().decode())


def feed_app(feed: LiveFeed, generation: str | None = "g1", **kwargs: Any) -> TestClient:
    app = FastAPI()
    app.include_router(create_live_router(lambda: feed, lambda: generation, **kwargs))
    return TestClient(app)


# ------------------------------------------------------------------ the feed


def test_feed_numbers_updates_and_reports_gaps() -> None:
    feed = LiveFeed(size=3)
    feed.publish("g1", "simulation")
    feed.publish("g1", "incident", ["a", "b"])
    assert feed.revision == 3
    updates, complete = feed.since(1)
    assert complete and [(u.revision, u.incident_id) for u in updates] == [(2, "a"), (3, "b")]
    feed.publish("g1", "incident", ["c"])  # revision 1 leaves the ring
    assert feed.since(0)[1] is False
    assert feed.since(1)[1] is True


def test_feed_appends_external_revisions_in_order_only() -> None:
    feed = LiveFeed()
    feed.advance_to(40)  # the distributed API starts after the database's latest update
    assert feed.since(40) == ([], True) and feed.since(39)[1] is False
    feed.append(Update(41, "g", None, "simulation"))
    feed.append(Update(41, "g", None, "simulation"))  # a repeated poll is ignored
    feed.append(Update(40, "g", None, "simulation"))
    assert [u.revision for u in feed.since(40)[0]] == [41]


# ------------------------------------------------------------------ the stream


def test_stream_says_hello_then_replays_updates_with_ids() -> None:
    feed = LiveFeed()
    feed.publish("g1", "simulation")
    feed.publish("g1", "incident", ["inc-1"])
    got = stream(feed_app(feed), "after=0")
    assert got[0] == ("hello", {"revision": 2, "generation_id": "g1"}, None)
    assert [(e, d["kind"], i) for e, d, i in got[1:]] == [
        ("update", "simulation", "1"),
        ("update", "incident", "2"),
    ]


def test_stream_without_a_position_starts_at_the_current_revision() -> None:
    feed = LiveFeed()
    feed.publish("g1", "simulation")
    assert [e for e, _, _ in stream(feed_app(feed))] == ["hello"]


def test_last_event_id_resumes_after_it() -> None:
    feed = LiveFeed()
    feed.publish("g1", "incident", ["a", "b", "c"])
    got = stream(feed_app(feed), headers={"Last-Event-ID": "2"})
    assert [(e, d.get("incident_id")) for e, d, _ in got] == [("hello", None), ("update", "c")]


def test_resync_when_the_missed_updates_left_the_ring() -> None:
    feed = LiveFeed(size=2)
    feed.publish("g1", "incident", ["a", "b", "c", "d"])
    got = stream(feed_app(feed), "after=1")
    assert [e for e, _, _ in got] == ["hello", "resync"]
    assert got[1][1] == {"revision": 4, "generation_id": "g1"}


def test_resync_when_the_client_is_ahead_of_a_restarted_api() -> None:
    feed = LiveFeed()  # a new process: revisions restart
    feed.publish("g2", "simulation")
    got = stream(feed_app(feed, "g2"), "after=57")
    assert [e for e, _, _ in got] == ["hello", "resync"]
    assert got[1][1] == {"revision": 1, "generation_id": "g2"}


def test_streams_beyond_the_cap_are_refused_with_503() -> None:
    response = feed_app(LiveFeed(), max_streams=0).get("/api/live?max_seconds=0.5")
    assert response.status_code == 503


# ------------------------------------------------------------------ publishers


def approve_first_action(get: Any, post: Any) -> str:
    run = post("/api/simulations", {"scenario_id": "brute_force_c2", "seed": 7})[1]
    incident = get("/api/incidents")[1][0]["incident_id"]
    action = get(f"/api/incidents/{incident}")[1]["actions"][0]
    status, _ = post(
        f"/api/actions/{action['action_id']}/approve",
        {"approver": "analyst", "reason": "", "generation_id": run["generation_id"]},
    )
    assert status == 200
    return str(incident)


def test_in_process_platform_publishes_runs_and_incident_changes() -> None:
    platform = Platform(generation_ids=generation_counter("live"))
    client = TestClient(app_for(platform))
    incident = approve_first_action(*http(client))
    updates, _ = platform.live.since(0)
    assert updates[0].kind == "simulation" and updates[0].generation_id == "live-1"
    assert any(u.kind == "incident" and u.incident_id == incident for u in updates[1:])
    got = stream(client, "after=0")
    assert [d["revision"] for e, d, _ in got if e == "update"] == [u.revision for u in updates]


def test_distributed_api_relays_updates_from_postgres(db: Database) -> None:
    cluster = LocalCluster(db, generation_ids=generation_counter("live"))
    client = TestClient(app_for(cluster.platform))
    incident = approve_first_action(*http(client))
    cluster.poller.step()
    updates, _ = cluster.live.since(0)
    kinds = {u.kind for u in updates}
    assert {"simulation", "incident"} <= kinds
    assert "graph" in kinds  # the projector announces graph progress
    assert any(u.kind == "incident" and u.incident_id == incident for u in updates)
    assert [u.revision for u in updates] == sorted({u.revision for u in updates})
    got = stream(client, "after=0")
    assert [d["revision"] for e, d, _ in got if e == "update"] == [u.revision for u in updates]
