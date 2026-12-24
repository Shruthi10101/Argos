"""In-process vs distributed equivalence over development scenarios and seeds.

    uv run python scripts/compose_equivalence.py --target local [--seeds 1-3] [--out DIR]
    uv run python scripts/compose_equivalence.py --target stack --api http://127.0.0.1:8011 \\
        --database-url postgresql+psycopg://argos:PASSWORD@127.0.0.1:55432/argos [--seeds 1-3]

Two checks, both against the unchanged in-process ``Platform``:

1. **HTTP sessions.** For every bundled scenario and seed, ``scripted_session`` (run, analyst
   action and rejection, approvals and verifications, refused commands) through the API; every
   response must be identical apart from the generation ID.
2. **Canonical results** for every development-split variant (docs/EVALUATION.md) and seed: the
   events, detections, incidents, verdicts, hypotheses and proposals the evaluation is scored
   from (``canonical_results``) must be identical.

``--target local`` runs the distributed components in this process (in-memory broker, SQLite).
``--target stack`` drives the running Compose services: commands go through the HTTP API (check
1) or the PostgreSQL outbox that the API service relays (check 2); results are read back from
PostgreSQL. It starts simulations on that stack, replacing whatever run is active there.

Only the development split is read; the held-out library is never opened. Results are written
as JSON with the commit, seeds and environment so the run can be repeated.
"""

from __future__ import annotations

import argparse
import json
import os
import platform as host
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]


def _seeds(text: str) -> list[int]:
    first, _, last = text.partition("-")
    return list(range(int(first), int(last or first) + 1))


def _git(*args: str) -> str:
    return subprocess.run(  # noqa: S603 - fixed git arguments
        ["git", *args],  # noqa: S607 - git from PATH, like every developer command here
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()


def _http(base_or_client: Any) -> tuple[Any, Any]:
    client = base_or_client

    def get(path: str) -> tuple[int, Any]:
        r = client.get(path)
        return r.status_code, r.json()

    def post(path: str, body: dict[str, Any]) -> tuple[int, Any]:
        r = client.post(path, json=body)
        return r.status_code, r.json()

    return get, post


def _inprocess_app() -> Any:
    from argos_api.live import create_live_router
    from argos_api.platform import Platform
    from argos_api.routes import create_router
    from fastapi import FastAPI

    app = FastAPI()
    app.state.platform = Platform()
    app.include_router(create_router(lambda: app.state.platform))
    app.include_router(
        create_live_router(
            lambda: app.state.platform.live, lambda: app.state.platform.generation_id
        )
    )
    return app


def _first_difference(a: Any, b: Any, path: str = "") -> str:
    if type(a) is not type(b):
        return f"{path or '/'}: type {type(a).__name__} != {type(b).__name__}"
    if isinstance(a, dict):
        for key in sorted(set(a) | set(b), key=str):
            if key not in a or key not in b:
                return f"{path}/{key}: present on one side only"
            if a[key] != b[key]:
                return _first_difference(a[key], b[key], f"{path}/{key}")
    if isinstance(a, list):
        if len(a) != len(b):
            return f"{path}: length {len(a)} != {len(b)}"
        for i, (x, y) in enumerate(zip(a, b, strict=True)):
            if x != y:
                return _first_difference(x, y, f"{path}[{i}]")
    return f"{path or '/'}: {a!r} != {b!r}"


def http_sessions(target: str, api: str | None, seeds: list[int]) -> list[dict[str, Any]]:
    from argos_ingestion.scenario import list_scenarios
    from argos_pipeline.equivalence import GRAPH_WAITS, digest, scripted_session
    from fastapi.testclient import TestClient

    rows = []
    distributed: Any
    tmp = None
    if target == "local":
        from argos_pipeline.local import LocalCluster
        from argos_storage.database import Database

        tmp = tempfile.TemporaryDirectory()
        db = Database(f"sqlite:///{tmp.name}/argos.db")
        db.create_all()
        cluster = LocalCluster(db)
        app = _inprocess_app()
        app.state.platform = cluster.platform
        distributed = TestClient(app)
    else:
        distributed = httpx.Client(base_url=api or "", timeout=180)
    try:
        for scenario_id in list_scenarios():
            for seed in seeds:
                expected = scripted_session(*_http(TestClient(_inprocess_app())), scenario_id, seed)
                GRAPH_WAITS.clear()
                started = time.perf_counter()
                actual = scripted_session(*_http(distributed), scenario_id, seed)
                seconds = time.perf_counter() - started
                waits = list(GRAPH_WAITS)
                equal = actual == expected
                rows.append(
                    {
                        "scenario_id": scenario_id,
                        "seed": seed,
                        "steps": len(expected),
                        "equal": equal,
                        "digest": digest(actual),
                        "session_seconds": round(seconds, 3),
                        "graph_reads": len(waits),
                        "graph_reads_behind": sum(w > 0.05 for w in waits),
                        "graph_max_catch_up_seconds": round(max(waits, default=0.0), 3),
                        "difference": None
                        if equal
                        else _first_difference({"s": expected}, {"s": actual}),
                    }
                )
                print(
                    f"http  {scenario_id:<24} seed {seed:<3} "
                    f"{'EQUAL' if equal else 'DIFFERENT'}  {seconds:6.2f}s",
                    flush=True,
                )
    finally:
        if tmp is not None:
            tmp.cleanup()
    return rows


def canonical(target: str, database_url: str | None, seeds: list[int] | None) -> list[dict]:
    from argos_api.platform import Platform
    from argos_evaluation.harness import variants
    from argos_evaluation.manifest import load_manifest
    from argos_pipeline.client import PipelineClient
    from argos_pipeline.equivalence import canonical_results, digest
    from argos_storage import repositories as repo
    from argos_storage.database import Database
    from argos_storage.schema import metadata  # noqa: F401 - tables registered

    manifest = load_manifest("development")
    run_seeds = seeds or manifest.seeds.values()
    tmp = None
    if target == "local":
        from argos_pipeline.local import LocalCluster

        tmp = tempfile.TemporaryDirectory()
        db = Database(f"sqlite:///{tmp.name}/argos.db")
        db.create_all()
        cluster = LocalCluster(db)
        client = cluster.client
        platform = cluster.platform
    else:
        from argos_pipeline.api import DistributedPlatform

        db = Database(database_url or os.environ["ARGOS_DATABASE_URL"])
        client = PipelineClient(db, timeout=600)
        platform = DistributedPlatform(db, client)

    rows = []
    try:
        for variant in variants(manifest):
            for seed in run_seeds:
                reference = Platform()
                reference.run_spec(variant.spec, seed)
                expected = canonical_results(reference.events.all(), reference.investigator)
                generation = f"equiv-{variant.variant_id}-{seed}-{uuid.uuid4().hex[:6]}"
                started = time.perf_counter()
                result = client.start(variant.spec, seed, generation_id=generation)
                seconds = time.perf_counter() - started
                if result.status != "ok":
                    rows.append(
                        {
                            "variant_id": variant.variant_id,
                            "seed": seed,
                            "equal": False,
                            "difference": f"start failed: {result.status} {result.error}",
                        }
                    )
                    continue
                with db.snapshot() as conn:
                    count = repo.event_count(conn, generation)
                    events = [e for _, e in repo.events_range(conn, generation, 0, count)]
                actual = canonical_results(events, platform.investigator)
                equal = actual == expected
                rows.append(
                    {
                        "variant_id": variant.variant_id,
                        "family": variant.family,
                        "seed": seed,
                        "events": len(expected["events"]),
                        "detections": len(expected["detections"]),
                        "incidents": len(expected["incidents"]),
                        "equal": equal,
                        "digest": digest(actual),
                        "run_seconds": round(seconds, 3),
                        "difference": None if equal else _first_difference(expected, actual),
                    }
                )
                print(
                    f"canon {variant.variant_id:<24} seed {seed:<3} "
                    f"{'EQUAL' if equal else 'DIFFERENT'}  {seconds:6.2f}s",
                    flush=True,
                )
    finally:
        db.dispose()
        if tmp is not None:
            tmp.cleanup()
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--target", choices=["local", "stack"], required=True)
    parser.add_argument("--api", help="Compose API base URL (stack)")
    parser.add_argument("--database-url", help="Compose PostgreSQL URL (stack)")
    parser.add_argument("--seeds", type=_seeds, help="e.g. 1-3; default: HTTP 7, manifest seeds")
    parser.add_argument("--skip-http", action="store_true")
    parser.add_argument("--skip-canonical", action="store_true")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    if args.target == "stack" and not (args.api and args.database_url):
        parser.error("--target stack needs --api and --database-url")

    started = time.time()
    http_rows = [] if args.skip_http else http_sessions(args.target, args.api, args.seeds or [7])
    canon_rows = (
        [] if args.skip_canonical else canonical(args.target, args.database_url, args.seeds)
    )
    rows = http_rows + canon_rows
    report = {
        "check": "in-process vs distributed equivalence",
        "target": args.target,
        "commit": _git("rev-parse", "HEAD"),
        "dirty": bool(_git("status", "--porcelain")),
        "seeds": args.seeds,
        "split": "development",
        "environment": {
            "python": sys.version.split()[0],
            "platform": host.platform(),
            "machine": host.machine(),
        },
        "http_sessions": http_rows,
        "canonical_results": canon_rows,
        "summary": {
            "http_equal": sum(r["equal"] for r in http_rows),
            "http_total": len(http_rows),
            "canonical_equal": sum(r["equal"] for r in canon_rows),
            "canonical_total": len(canon_rows),
            "wall_seconds": round(time.time() - started, 1),
        },
    }
    print(json.dumps(report["summary"]))
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        part = "-http" if args.skip_canonical else "-canonical" if args.skip_http else ""
        (args.out / f"equivalence-{args.target}{part}.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n"
        )
    return 0 if all(r["equal"] for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
