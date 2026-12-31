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
3. **Evaluation metrics** (``--metrics``) for every development variant and seed: the Phase 2
   harness's own observation records, for the detection window and for every scripted response
   path (approve, then verify), are rebuilt from the distributed run and must equal the records
   ``argos_evaluation.harness`` produces in-process; the per-run scores and the overall metric
   section (EVALUATION.md section 7) must be identical too.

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


RESULTS_DIR = "docs/evaluation/phase3/"


def _dirty_paths(status: str) -> list[str]:
    """Uncommitted paths, apart from this phase's result files (other runs' outputs)."""
    paths = [line.split(maxsplit=1)[1] for line in status.splitlines() if line.strip()]
    return [p for p in paths if not p.startswith(RESULTS_DIR)]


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
                if not equal:
                    print(f"      first difference: {rows[-1]['difference']}", flush=True)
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


class _Distributed:
    """Fills the harness's observation records (``RunObs``, ``PathObs``) from a distributed run,
    mirroring ``argos_evaluation.harness.observe`` and ``_run_path`` line for line. Everything
    is read back from the system of record: events, detections with their trigger event and
    emission count, and investigation state from PostgreSQL. The simulator's labels come from
    replaying the ingestion journal (``IngestionWorker.recover``, the crash-recovery path),
    because ground truth never leaves the simulator."""

    def __init__(self, db: Any, client: Any, platform: Any):
        self.db, self.client, self.platform = db, client, platform

    def _start(self, variant: Any, seed: int, label: str) -> str:
        generation = f"metrics-{variant.variant_id}-{seed}-{label}-{uuid.uuid4().hex[:6]}"
        result = self.client.start(variant.spec, seed, generation_id=generation)
        if result.status != "ok":
            raise RuntimeError(f"start failed: {result.status} {result.error}")
        return generation

    def _labels(self) -> dict[str, Any]:
        from argos_pipeline.ingestion import IngestionWorker

        worker = IngestionWorker()
        worker.recover(self.db)
        if worker.simulator is None:
            raise RuntimeError("no active simulation to recover")
        return dict(worker.simulator.labels)

    def _events(self, generation: str) -> list[Any]:
        from argos_storage import repositories as repo

        with self.db.snapshot() as conn:
            count = repo.event_count(conn, generation)
            return [e for _, e in repo.events_range(conn, generation, 0, count)]

    def observe(self, variant: Any, seed: int) -> Any:
        from argos_evaluation.harness import _host, _proposals, check_observed_actors
        from argos_evaluation.observe import DetectionObs, EventLabel, EventObs, IncidentObs, RunObs
        from argos_storage import repositories as repo
        from argos_storage import schema as t
        from sqlalchemy import func, select

        generation = self._start(variant, seed, "window")
        events = [
            EventObs(event_id=e.event_id, time=e.time, order=index, host=_host(e))
            for index, e in enumerate(self._events(generation))
        ]
        labels = {
            event_id: EventLabel(actor=label.actor, malicious=label.malicious, phase=label.phase)
            for event_id, label in self._labels().items()
        }
        check_observed_actors(labels, variant.inventory)
        with self.db.snapshot() as conn:
            triggers = {
                d.detection_id: trigger for _, trigger, d in repo.detections(conn, generation)
            }
            duplicates = conn.execute(
                select(func.coalesce(func.sum(t.detections.c.emissions - 1), 0)).where(
                    t.detections.c.generation_id == generation
                )
            ).scalar_one()
        inv = self.platform.investigator
        detections = [
            DetectionObs(
                detection_id=d.detection_id,
                detector_id=d.detector_id,
                event_ids=d.event_ids,
                trigger_event_id=triggers.get(d.detection_id),
                attributes=dict(d.attributes),
                time=d.time,
            )
            for d in inv.detections.values()
        ]
        incidents = [
            IncidentObs(
                incident_id=i.incident_id,
                detection_ids=tuple(i.detection_ids),
                first_seen=i.first_seen,
                verdict=inv.verdicts[i.incident_id].value,
                top_hypothesis=inv.hypotheses[i.incident_id][0].template_id
                if inv.hypotheses.get(i.incident_id)
                else None,
                proposals=tuple(sorted(_proposals(inv.incident_actions(i.incident_id)))),
            )
            for i in inv.incidents.values()
        ]
        return RunObs(
            variant_id=variant.variant_id,
            family=variant.family,
            seed=seed,
            events=events,
            labels=labels,
            detections=detections,
            incidents=incidents,
            actors=dict(variant.actors),
            duplicate_emissions=int(duplicates),
            entities=len(variant.spec.hosts) + len(variant.spec.users),
            window_days=variant.spec.duration_minutes / 1440,
        )

    def respond(self, variant: Any, seed: int, run: Any) -> list[Any]:
        """``harness.respond`` with ``_run_path`` replaced by the distributed path."""
        from argos_evaluation import harness

        original = harness._run_path
        harness._run_path = self._run_path
        try:
            return harness.respond(variant, seed, run)
        finally:
            harness._run_path = original

    def _run_path(
        self,
        variant: Any,
        seed: int,
        actor: str,
        incident: str,
        name: str,
        approve: frozenset[Any],
        members: dict[str, frozenset[str]],
    ) -> Any:
        from argos_core.transitions import InvalidTransitionError
        from argos_evaluation.harness import APPROVER, _involves, _proposals, pair
        from argos_evaluation.metrics import LabelError
        from argos_evaluation.observe import PathObs, WindowEvent
        from argos_investigation.workflow import ApprovalError

        generation = self._start(variant, seed, name)
        offered = _proposals(self.platform.investigator.incident_actions(incident))
        approved = tuple(sorted(approve))
        try:
            for chosen in approved:
                self.platform.approve(
                    offered[chosen].action_id,
                    approver=APPROVER,
                    reason=f"scripted {name} response path (evaluation)",
                    generation_id=generation,
                )
            before = set(self._labels())
            result = self.platform.verify(incident, generation_id=generation)
        except (InvalidTransitionError, ApprovalError) as exc:
            return PathObs(
                actor, incident, name, not_runnable=f"workflow refused: {type(exc).__name__}"
            )
        delivered = {e.event_id: e for e in self._events(generation)}
        window = []
        for event_id, label in self._labels().items():
            if event_id in before:
                continue
            event = delivered.get(event_id)
            if event is None:
                raise LabelError(f"window event {event_id} was never delivered")
            window.append(
                WindowEvent(
                    actor=label.actor,
                    malicious=label.malicious,
                    outcome=label.outcome.value,
                    prevented_by=None if label.prevented_by is None else pair(*label.prevented_by),
                    involves=_involves(event),
                )
            )
        by_id = {offered[p].action_id: p for p in approved}
        return PathObs(
            actor=actor,
            incident_id=incident,
            path=name,
            approved=approved,
            passed=result.passed,
            action_outcomes={
                by_id[o.action_id]: o.outcome.value
                for o in result.action_outcomes
                if o.action_id in by_id
            },
            window=tuple(window),
            incident_actors=members.get(incident, frozenset()),
        )


def metrics(
    target: str, database_url: str | None, seeds: list[int] | None
) -> tuple[list[dict], dict[str, Any]]:
    """The Phase 2 harness on both deployments: every observation record (detection window and
    scripted response paths) must be identical, and so must the scored metrics."""
    from argos_evaluation.evaluate import _recall
    from argos_evaluation.harness import observe, respond, variants
    from argos_evaluation.manifest import load_manifest
    from argos_evaluation.metrics import RunCounts, score_run
    from argos_evaluation.schema import section
    from argos_pipeline.client import PipelineClient
    from argos_storage.database import Database
    from argos_storage.schema import metadata  # noqa: F401 - tables registered

    manifest = load_manifest("development")
    run_seeds = seeds or list(manifest.seeds.values())
    tmp = None
    if target == "local":
        from argos_pipeline.local import LocalCluster

        tmp = tempfile.TemporaryDirectory()
        db = Database(f"sqlite:///{tmp.name}/argos.db")
        db.create_all()
        cluster = LocalCluster(db)
        distributed = _Distributed(db, cluster.client, cluster.platform)
    else:
        from argos_pipeline.api import DistributedPlatform

        db = Database(database_url or os.environ["ARGOS_DATABASE_URL"])
        client = PipelineClient(db, timeout=600)
        distributed = _Distributed(db, client, DistributedPlatform(db, client))

    rows: list[dict] = []
    found = variants(manifest)
    totals = {side: RunCounts() for side in ("inprocess", "distributed")}
    per_variant: dict[str, dict[str, RunCounts]] = {side: {} for side in totals}
    try:
        for variant in found:
            for side in totals:
                per_variant[side][variant.variant_id] = RunCounts()
            for seed in run_seeds:
                started = time.perf_counter()
                expected = observe(variant, seed)
                expected.responses = respond(variant, seed, expected)
                actual = distributed.observe(variant, seed)
                actual.responses = distributed.respond(variant, seed, actual)
                seconds = time.perf_counter() - started
                scores = {"inprocess": score_run(expected), "distributed": score_run(actual)}
                for side, counts in scores.items():
                    per_variant[side][variant.variant_id].add(counts)
                    totals[side].add(counts)
                equal = expected == actual
                paths = [p for p in expected.responses if p.not_runnable is None]
                rows.append(
                    {
                        "variant_id": variant.variant_id,
                        "family": variant.family,
                        "seed": seed,
                        "observations_equal": equal,
                        "scores_equal": scores["inprocess"] == scores["distributed"],
                        "equal": equal and scores["inprocess"] == scores["distributed"],
                        "response_paths_run": len(paths),
                        "seconds": round(seconds, 3),
                        "difference": None
                        if equal
                        else _first_difference(_plain(expected), _plain(actual)),
                    }
                )
                print(
                    f"metric {variant.variant_id:<24} seed {seed:<3} "
                    f"{'EQUAL' if rows[-1]['equal'] else 'DIFFERENT'}  "
                    f"paths {len(paths)}  {seconds:6.2f}s",
                    flush=True,
                )
    finally:
        db.dispose()
        if tmp is not None:
            tmp.cleanup()

    def overall(side: str) -> Any:
        return section(
            totals[side],
            variants=len(found),
            variant_recalls=[_recall(c) for c in per_variant[side].values()],
        ).model_dump(mode="json")

    sections = {side: overall(side) for side in totals}
    # The committed Phase 2 development baseline was scored on the manifest's seeds; when this
    # run used the same seeds, the distributed metrics must also equal that recorded result.
    baseline_path = ROOT.parent / "docs" / "evaluation" / "development" / "result.json"
    baseline = json.loads(baseline_path.read_text())
    same_seeds = list(baseline["provenance"]["seeds"]) == list(run_seeds)
    summary = {
        "matches_committed_baseline": (
            json.loads(json.dumps(sections["distributed"])) == baseline["overall"]
            if same_seeds
            else None
        ),
        "committed_baseline": str(baseline_path.relative_to(ROOT.parent)),
        "overall_metrics_equal": sections["inprocess"] == sections["distributed"],
        "overall_digest": digest_of(sections["distributed"]),
        "overall": sections["distributed"],
    }
    return rows, summary


def _plain(value: Any) -> Any:
    """Dataclasses to JSON-like values, for locating the first difference."""
    import dataclasses

    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: _plain(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple | frozenset | set):
        items = [_plain(v) for v in value]
        return sorted(items, key=str) if isinstance(value, frozenset | set) else items
    return value if isinstance(value, str | int | float | bool | type(None)) else str(value)


def digest_of(value: Any) -> str:
    from argos_pipeline.equivalence import digest

    return digest(value)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--target", choices=["local", "stack"], required=True)
    parser.add_argument("--api", help="Compose API base URL (stack)")
    parser.add_argument("--database-url", help="Compose PostgreSQL URL (stack)")
    parser.add_argument("--seeds", type=_seeds, help="e.g. 1-3; default: HTTP 7, manifest seeds")
    parser.add_argument("--skip-http", action="store_true")
    parser.add_argument("--skip-canonical", action="store_true")
    parser.add_argument("--metrics", action="store_true", help="also run check 3 (slow)")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    if args.target == "stack" and not (args.api and args.database_url):
        parser.error("--target stack needs --api and --database-url")

    started = time.time()
    http_rows = [] if args.skip_http else http_sessions(args.target, args.api, args.seeds or [7])
    canon_rows = (
        [] if args.skip_canonical else canonical(args.target, args.database_url, args.seeds)
    )
    metric_rows, metric_summary = (
        metrics(args.target, args.database_url, args.seeds) if args.metrics else ([], {})
    )
    rows = http_rows + canon_rows + metric_rows
    report = {
        "check": "in-process vs distributed equivalence",
        "target": args.target,
        "commit": _git("rev-parse", "HEAD"),
        "dirty_paths": _dirty_paths(_git("status", "--porcelain", "--untracked-files=all")),
        "seeds": args.seeds,
        "split": "development",
        "environment": {
            "python": sys.version.split()[0],
            "platform": host.platform(),
            "machine": host.machine(),
        },
        "http_sessions": http_rows,
        "canonical_results": canon_rows,
        "evaluation_metrics": metric_rows,
        "evaluation_metrics_summary": metric_summary,
        "summary": {
            "http_equal": sum(r["equal"] for r in http_rows),
            "http_total": len(http_rows),
            "canonical_equal": sum(r["equal"] for r in canon_rows),
            "canonical_total": len(canon_rows),
            "metrics_equal": sum(r["equal"] for r in metric_rows),
            "metrics_total": len(metric_rows),
            "overall_metrics_equal": metric_summary.get("overall_metrics_equal"),
            "matches_committed_baseline": metric_summary.get("matches_committed_baseline"),
            "wall_seconds": round(time.time() - started, 1),
        },
    }
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        legs = [
            name
            for name, ran in (
                ("http", http_rows),
                ("canonical", canon_rows),
                ("metrics", metric_rows),
            )
            if ran
        ]
        (args.out / f"equivalence-{args.target}-{'-'.join(legs)}.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n"
        )
    ok = (
        all(r["equal"] for r in rows)
        and metric_summary.get("overall_metrics_equal", True)
        and metric_summary.get("matches_committed_baseline") is not False
    )
    print(json.dumps(report["summary"]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
