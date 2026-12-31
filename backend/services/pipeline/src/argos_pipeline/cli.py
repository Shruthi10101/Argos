"""``argos-service``: run a service or an operational command.

    argos-service ingestion | detection | investigation   run a worker service
    argos-service init                                     migrate, create topics, graph schema
    argos-service rebuild-graph [--generation ID]          rebuild Neo4j from PostgreSQL deltas
    argos-service audit-verify [--generation ID]           check the audit hash chain

Configuration comes from the environment (argos_pipeline.config).
"""

from __future__ import annotations

import argparse
import json
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="argos-service")
    parser.add_argument(
        "command",
        choices=[
            "ingestion",
            "detection",
            "investigation",
            "init",
            "rebuild-graph",
            "audit-verify",
        ],
    )
    parser.add_argument("--generation", default=None)
    args = parser.parse_args(argv)
    if args.command in ("ingestion", "detection", "investigation", "init"):
        from argos_pipeline.service import main as run

        return run(args.command)

    from argos_observability.logs import configure_logging
    from argos_storage import repositories as repo
    from argos_storage.database import Database

    from argos_pipeline.config import Settings

    settings = Settings.from_env("ops")
    configure_logging("ops", settings.log_level)
    db = Database(settings.database_url)
    with db.snapshot() as conn:
        generation = args.generation
        if generation is None:
            active = repo.active_generation(conn)
            if active is None:
                print("no active generation", file=sys.stderr)
                return 1
            generation = active.generation_id
        if args.command == "audit-verify":
            ok = repo.verify_audit_chain(conn, generation)
            print(json.dumps({"generation_id": generation, "audit_chain_valid": ok}))
            return 0 if ok else 1
        deltas = repo.graph_deltas(conn, generation)

    import time

    from argos_core.ports import InMemoryGraphStore
    from argos_storage.neo4j_graph import Neo4jGraphStore, connect

    from argos_pipeline.graphsync import apply_ops, digest, rebuild

    mirror = InMemoryGraphStore()
    for _revision, ops in deltas:
        apply_ops(mirror, ops)
    driver = connect(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password)
    store = Neo4jGraphStore(driver, generation)
    started = time.perf_counter()
    applied = rebuild(store, deltas)
    seconds = time.perf_counter() - started
    expected, actual = digest(mirror.nodes(), mirror.edges()), digest(store.nodes(), store.edges())
    driver.close()
    print(
        json.dumps(
            {
                "generation_id": generation,
                "revisions_applied": applied,
                "seconds": round(seconds, 3),
                "expected": expected,
                "rebuilt": actual,
                "consistent": expected == actual,
            }
        )
    )
    return 0 if expected == actual else 1


if __name__ == "__main__":
    raise SystemExit(main())
