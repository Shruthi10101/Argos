"""The distributed pipeline serves exactly what the in-process pipeline serves.

Same scenario, same seed, same analyst workflow, through the same HTTP routes: every response
and every full snapshot (incidents, detections, hypotheses, actions, verifications, cited
events, audit trail, evidence graph) must be identical apart from the run's random
generation ID. Runs over the single-process cluster (in-memory broker, SQLite); the Compose
check (scripts/compose_equivalence.py) repeats it over Kafka, PostgreSQL and Neo4j.
"""

from __future__ import annotations

import pytest
from argos_ingestion.scenario import list_scenarios, load_scenario
from argos_pipeline.equivalence import scripted_session
from fastapi.testclient import TestClient

from tests.pipeline.conftest import http


@pytest.mark.parametrize("scenario_id", list_scenarios())
def test_distributed_session_equals_in_process(
    scenario_id: str, inprocess_client: TestClient, distributed_client: TestClient
) -> None:
    seed = load_scenario(scenario_id).default_seed
    expected = scripted_session(*http(inprocess_client), scenario_id, seed)
    actual = scripted_session(*http(distributed_client), scenario_id, seed)
    assert [s["step"] for s in actual] == [s["step"] for s in expected]
    for want, got in zip(expected, actual, strict=True):
        assert got == want, want["step"]


def test_second_run_replaces_the_first(
    inprocess_client: TestClient, distributed_client: TestClient
) -> None:
    for client in (inprocess_client, distributed_client):
        get, post = http(client)
        assert post("/api/simulations", {"scenario_id": "brute_force_c2", "seed": 7})[0] == 201
        assert post("/api/simulations", {"scenario_id": "brute_force_c2", "seed": 8})[0] == 201
    a = scripted_session(*http(inprocess_client), "brute_force_c2", 9)
    b = scripted_session(*http(distributed_client), "brute_force_c2", 9)
    assert a == b
