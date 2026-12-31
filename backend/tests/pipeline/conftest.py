"""Fixtures for the distributed pipeline, offline.

The pipeline runs in one process (argos_pipeline.local.LocalCluster) over the in-memory broker
and a SQLite file database, so these tests need no containers and no sockets. The same code runs
against PostgreSQL, Kafka and Neo4j in tests/integration (CI and Compose).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from argos_api.live import create_live_router
from argos_api.platform import Platform
from argos_api.routes import create_router
from argos_pipeline.local import LocalCluster
from argos_storage.database import Database
from fastapi import FastAPI
from fastapi.testclient import TestClient


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    database = Database(f"sqlite:///{tmp_path / 'argos.db'}")
    database.create_all()
    yield database
    database.dispose()


def generation_counter(prefix: str) -> Callable[[], str]:
    numbers = count(1)
    return lambda: f"{prefix}-{next(numbers)}"


@pytest.fixture
def cluster(db: Database) -> LocalCluster:
    return LocalCluster(db, generation_ids=generation_counter("dist"))


def app_for(platform: Any) -> FastAPI:
    app = FastAPI()
    app.state.platform = platform
    app.include_router(create_router(lambda: app.state.platform))
    app.include_router(
        create_live_router(
            lambda: app.state.platform.live, lambda: app.state.platform.generation_id
        )
    )
    return app


@pytest.fixture
def distributed_client(cluster: LocalCluster) -> TestClient:
    return TestClient(app_for(cluster.platform))


@pytest.fixture
def inprocess_client() -> TestClient:
    return TestClient(app_for(Platform(generation_ids=generation_counter("inproc"))))


def http(client: TestClient) -> tuple[Any, Any]:
    def get(path: str) -> tuple[int, Any]:
        response = client.get(path)
        return response.status_code, response.json()

    def post(path: str, body: dict[str, Any]) -> tuple[int, Any]:
        response = client.post(path, json=body)
        return response.status_code, response.json()

    return get, post
