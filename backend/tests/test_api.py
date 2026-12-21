import re

import pytest

import main
from llm_client import LLMUnavailableError
from schemas import MAX_LOG_CHARS

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_analyze_end_to_end_is_deterministic_without_llm(client, fake_llm, brute_force_logs):
    first = client.post("/analyze", json={"logs": brute_force_logs})
    second = client.post("/analyze", json={"logs": brute_force_logs})

    assert first.status_code == 200
    assert first.json() == second.json()
    assert fake_llm == []  # no LLM call unless llm_narrative is requested
    body = first.json()
    assert body["narrative_source"] == "template"
    # credential_compromise: 5 of 10 evidence weight -> 5.0, Medium. The LOGIN_SUCCESS line
    # records no target host, so the later connection to 91.234.33.20 cannot be tied to that
    # login: it is reported as a detection but does not count as follow-on evidence, and no block
    # of it is proposed (review finding H1; was 7.0, High).
    assert body["risk"]["score"] == 5.0
    assert body["risk"]["severity"] == "Medium"
    assert {t["technique_id"] for t in body["mitre_mapping"]} >= {"T1110", "T1078", "T1071"}
    remediation = " ".join(body["remediation_steps"])
    for target in ("185.220.101.45", "admin"):
        assert target in remediation
    assert "block_ip 91.234.33.20" not in remediation
    assert "91.234.33.20" in body["technical_report"]
    steps = body["remediation_steps"]
    assert all(step.startswith("[Simulated, requires approval]") for step in steps)
    assert body["executive_summary"] != body["technical_report"]
    assert len(body["timeline"]) == 6


def test_analyze_cites_only_events_from_the_request(client, brute_force_logs):
    from argos_api.analyze import run_batch

    known = {e.event_id for e in run_batch(brute_force_logs).events}
    body = client.post("/analyze", json={"logs": brute_force_logs}).json()

    text = body["technical_report"] + " ".join(body["remediation_steps"])
    segments = re.findall(r"(?:Events|evidence): ([^\n]*)", text)
    cited = {i for seg in segments for i in UUID.findall(seg)}
    assert len(segments) >= 10
    assert cited
    assert cited <= known


def test_analyze_with_no_detections_proposes_nothing(client):
    logs = "2026-06-28 09:00:00 LOGIN_SUCCESS user=alice ip=10.0.0.51"
    body = client.post("/analyze", json={"logs": logs}).json()

    assert body["incident_title"] == "No detections in the supplied logs"
    assert body["risk"]["severity"] == "Low"
    assert body["mitre_mapping"] == []
    assert body["remediation_steps"] == [
        "No containment proposed: no detector fired on these logs."
    ]


def test_analyze_llm_narrative_is_opt_in_and_labelled(client, fake_llm, brute_force_logs):
    body = client.post("/analyze", json={"logs": brute_force_logs, "llm_narrative": True}).json()

    assert len(fake_llm) == 1  # report agent only
    assert body["narrative_source"] == "llm"
    assert "91.234.33.20" in body["technical_report"]  # technical report stays deterministic


@pytest.mark.parametrize("logs", ["", "x" * (MAX_LOG_CHARS + 1)])
def test_analyze_rejects_empty_or_oversized_logs(client, logs):
    assert client.post("/analyze", json={"logs": logs}).status_code == 422


def test_analyze_returns_503_when_requested_llm_unavailable(
    client, monkeypatch, brute_force_logs
):
    def unavailable(*_):
        raise LLMUnavailableError("OPENAI_API_KEY is not set.")

    monkeypatch.setattr("agents.report_agent.call_llm", unavailable)
    response = client.post("/analyze", json={"logs": brute_force_logs, "llm_narrative": True})

    assert response.status_code == 503
    assert "OPENAI_API_KEY" in response.json()["detail"]


def test_rate_limit(client, fake_llm, monkeypatch):
    monkeypatch.setattr(main, "RATE_LIMIT_PER_MINUTE", 2)
    payload = {"logs": "2026-06-28 09:00:00 LOGIN_SUCCESS user=alice"}

    assert client.post("/analyze", json=payload).status_code == 200
    assert client.post("/analyze", json=payload).status_code == 200
    assert client.post("/analyze", json=payload).status_code == 429
