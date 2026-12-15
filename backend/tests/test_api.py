import pytest

import main
from llm_client import LLMUnavailableError
from schemas import MAX_LOG_CHARS


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_analyze_end_to_end(client, fake_llm, brute_force_logs):
    response = client.post("/analyze", json={"logs": brute_force_logs})

    assert response.status_code == 200
    body = response.json()
    assert body["risk"]["severity"] == "Critical"
    assert {t["technique_id"] for t in body["mitre_mapping"]} >= {"T1110", "T1078"}
    assert len(body["remediation_steps"]) == 6
    assert body["executive_summary"] != body["technical_report"]
    assert len(body["timeline"]) == 6
    # threat, remediation and report agents each call the LLM once
    assert len(fake_llm) == 3


@pytest.mark.parametrize("logs", ["", "x" * (MAX_LOG_CHARS + 1)])
def test_analyze_rejects_empty_or_oversized_logs(client, logs):
    assert client.post("/analyze", json={"logs": logs}).status_code == 422


def test_analyze_returns_503_when_llm_unavailable(client, monkeypatch, brute_force_logs):
    def unavailable(*_):
        raise LLMUnavailableError("OPENAI_API_KEY is not set.")

    monkeypatch.setattr("agents.threat_agent.call_llm", unavailable)
    response = client.post("/analyze", json={"logs": brute_force_logs})

    assert response.status_code == 503
    assert "OPENAI_API_KEY" in response.json()["detail"]


def test_rate_limit(client, fake_llm, monkeypatch):
    monkeypatch.setattr(main, "RATE_LIMIT_PER_MINUTE", 2)
    payload = {"logs": "2026-06-28 09:00:00 LOGIN_SUCCESS user=alice"}

    assert client.post("/analyze", json=payload).status_code == 200
    assert client.post("/analyze", json=payload).status_code == 200
    assert client.post("/analyze", json=payload).status_code == 429
