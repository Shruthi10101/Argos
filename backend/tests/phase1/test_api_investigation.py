"""End-to-end through HTTP: scenario -> incident -> hypotheses -> approval -> verification."""

import pytest

from tests.conftest import load_sample

C2, SOURCE = "91.234.33.20", "185.220.101.45"


def _start(client, scenario="brute_force_c2", seed=None):
    response = client.post("/api/simulations", json={"scenario_id": scenario, "seed": seed})
    assert response.status_code == 201, response.text
    return response.json()


def _only_incident(client):
    [summary] = client.get("/api/incidents").json()
    return summary


def test_scenarios_are_listed(client):
    scenarios = {s["scenario_id"]: s for s in client.get("/api/scenarios").json()}
    assert set(scenarios) == {"brute_force_c2", "admin_typo_lookalike", "background_only"}
    assert scenarios["brute_force_c2"]["malicious_actors"] == 1
    assert scenarios["admin_typo_lookalike"]["malicious_actors"] == 0


def test_no_simulation_yet(client):
    assert client.get("/api/simulations/current").status_code == 404
    assert client.get("/api/incidents").json() == []


def test_full_lifecycle_over_http(client):
    sim = _start(client)
    assert sim["event_count"] == 300 and sim["seed"] == 7
    assert len(sim["incident_ids"]) == 1

    summary = _only_incident(client)
    assert summary["verdict"] == "malicious"
    assert summary["investigation_state"] == "awaiting_approval"
    assert summary["pending_actions"] == 3
    incident_id = summary["incident_id"]

    detail = client.get(f"/api/incidents/{incident_id}").json()
    cited = {e["event_id"] for e in detail["events"]}
    assert {d["detector_id"] for d in detail["detections"]} == {
        "auth.failed_then_successful_login",
        "net.first_seen_destination_after_login",
        "net.beacon_periodicity",
    }
    assert all(set(d["event_ids"]) <= cited for d in detail["detections"])
    assert all(set(p["event_ids"]) <= cited for h in detail["hypotheses"] for p in h["predicates"])
    assert detail["hypotheses"][0]["template_id"] == "credential_compromise"
    for key in ("labels", "malicious", "ground_truth"):
        assert key not in str(detail["events"]).lower()

    graph = client.get(f"/api/incidents/{incident_id}/graph").json()
    node_ids = {n["node_id"] for n in graph["nodes"]}
    assert graph["root"] == incident_id
    assert all(e["source"] in node_ids and e["target"] in node_ids for e in graph["edges"])
    assert all(e["event_ids"] for e in graph["edges"])

    actions = {a["target"]: a for a in detail["actions"]}
    # Insufficient response first.
    approved = client.post(
        f"/api/actions/{actions[SOURCE]['action_id']}/approve",
        json={"approver": "dana", "reason": "block attacker"},
    )
    assert approved.status_code == 200 and approved.json()["status"] == "executed"
    first = client.post(f"/api/incidents/{incident_id}/verify").json()
    assert first["result"]["passed"] is False
    assert first["incident"]["status"] == "open"

    client.post(f"/api/actions/{actions[C2]['action_id']}/approve", json={"approver": "dana"})
    second = client.post(f"/api/incidents/{incident_id}/verify").json()
    assert second["result"]["passed"] is True
    assert second["incident"]["status"] == "resolved"
    assert _only_incident(client)["pending_actions"] == 0  # the unused proposal is moot now

    audit = client.get("/api/audit").json()
    assert [r["sequence"] for r in audit] == list(range(1, len(audit) + 1))
    assert {r["actor"] for r in audit if r["after"] == "approved"} == {"dana"}


def test_lookalike_is_closed_benign_over_http(client):
    _start(client, "admin_typo_lookalike")
    summary = _only_incident(client)

    assert summary["verdict"] == "benign"
    assert summary["status"] == "closed_benign"
    assert summary["pending_actions"] == 0
    assert summary["top_hypothesis"] == "Legitimate user mistyped their password"


def test_background_only_has_no_incidents(client):
    sim = _start(client, "background_only")
    assert sim["incident_ids"] == []


def test_same_seed_same_result_over_http(client):
    first = _start(client, seed=42)
    first_detail = client.get(f"/api/incidents/{first['incident_ids'][0]}").json()
    second = _start(client, seed=42)
    second_detail = client.get(f"/api/incidents/{second['incident_ids'][0]}").json()

    assert first["run_id"] == second["run_id"]
    assert first_detail == second_detail


@pytest.mark.parametrize(
    ("method", "path", "body", "status"),
    [
        ("post", "/api/simulations", {"scenario_id": "nope"}, 404),
        ("post", "/api/simulations", {"scenario_id": "brute_force_c2", "seed": -1}, 422),
        ("post", "/api/simulations", {"scenario_id": "brute_force_c2", "extra": 1}, 422),
        ("get", "/api/incidents/nope", None, 404),
        ("get", "/api/incidents/nope/graph", None, 404),
        ("post", "/api/actions/nope/approve", {"approver": "dana"}, 404),
        ("post", "/api/incidents/nope/verify", None, 404),
    ],
)
def test_error_mapping(client, method, path, body, status):
    _start(client)
    response = getattr(client, method)(path, **({"json": body} if body is not None else {}))
    assert response.status_code == status


def test_invalid_transitions_return_409(client):
    _start(client)
    summary = _only_incident(client)
    detail = client.get(f"/api/incidents/{summary['incident_id']}").json()
    action_id = detail["actions"][0]["action_id"]

    assert client.post(f"/api/incidents/{summary['incident_id']}/verify").status_code == 409
    client.post(f"/api/actions/{action_id}/reject", json={"approver": "dana", "reason": "no"})
    response = client.post(f"/api/actions/{action_id}/approve", json={"approver": "dana"})
    assert response.status_code == 409
    assert response.json()["detail"] == "action: transition rejected -> approved is not allowed"


@pytest.mark.parametrize("approver", ["", "argos", "argos-bot"])
def test_approval_requires_a_named_human(client, approver):
    _start(client)
    detail = client.get(f"/api/incidents/{_only_incident(client)['incident_id']}").json()
    response = client.post(
        f"/api/actions/{detail['actions'][0]['action_id']}/approve", json={"approver": approver}
    )
    assert response.status_code == 422


def test_analyst_can_add_an_action(client):
    _start(client)
    incident_id = _only_incident(client)["incident_id"]
    response = client.post(
        f"/api/incidents/{incident_id}/actions",
        json={"action_type": "block_ip", "target": "203.0.113.5", "analyst": "dana"},
    )
    assert response.status_code == 201
    assert response.json()["status"] == "proposed"
    bad = client.post(
        f"/api/incidents/{incident_id}/actions",
        json={"action_type": "block_ip", "target": "not-an-ip", "analyst": "dana"},
    )
    assert bad.status_code == 422


def test_v1_samples_through_analyze(client):
    beacon = client.post("/analyze", json={"logs": load_sample("malware_beacon.txt")}).json()
    insider = client.post("/analyze", json={"logs": load_sample("insider_threat.txt")}).json()

    # One sensor alert, no Argos-native evidence: inconclusive, so nothing proposed.
    assert "inconclusive" in beacon["remediation_steps"][0]
    assert [t["technique_id"] for t in beacon["mitre_mapping"]] == ["T1071"]
    # No Phase 1 detector covers insider data exfiltration (documented limitation).
    assert insider["incident_title"] == "No detections in the supplied logs"
