"""Canonical, comparable views of what the API serves, for in-process vs distributed checks.

``api_snapshot`` reads every investigation endpoint and removes only what legitimately differs
between two runs of the same scenario and seed: the run's ``generation_id`` (a random instance
ID) and the graph's ``consistent`` flag (always true in-process). ``scripted_session`` drives
the same analyst workflow through any client and records every response, including refusals,
so two deployments can be compared response by response.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Iterable
from typing import Any

from argos_core.events import Event
from argos_investigation.workflow import Investigator

Get = Callable[[str], tuple[int, Any]]
Post = Callable[[str, dict[str, Any]], tuple[int, Any]]

APPROVER = "equivalence-check"


def _strip(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _strip(v) for k, v in value.items() if k not in ("generation_id", "consistent")}
    if isinstance(value, list):
        return [_strip(v) for v in value]
    return value


# Seconds each graph read waited for the projection to catch up (distributed only), so checks
# can report how eventually consistent the graph was. Never part of a snapshot.
GRAPH_WAITS: list[float] = []


def read_graph(get: Get, incident_id: str, timeout: float = 60.0) -> Any:
    """The incident's graph once the server reports it consistent, as a live client would
    refetch it after the projector's ``graph`` update. A graph still behind after ``timeout``
    is returned as is, so the comparison fails and says so."""
    started = time.monotonic()
    while True:
        status, graph = get(f"/api/incidents/{incident_id}/graph")
        if status != 200 or graph.get("consistent", True):
            break
        if time.monotonic() - started > timeout:
            break
        time.sleep(0.1)
    GRAPH_WAITS.append(time.monotonic() - started)
    return graph


def api_snapshot(get: Get) -> dict[str, Any]:
    status, simulation = get("/api/simulations/current")
    if status != 200:
        return {"simulation": {"status": status}}
    _, incidents = get("/api/incidents")
    details: dict[str, Any] = {}
    graphs: dict[str, Any] = {}
    for incident in incidents:
        iid = incident["incident_id"]
        details[iid] = get(f"/api/incidents/{iid}")[1]
        graphs[iid] = read_graph(get, iid)
    _, audit = get("/api/audit")
    snapshot: dict[str, Any] = _strip(
        {
            "simulation": simulation,
            "incidents": incidents,
            "details": details,
            "graphs": graphs,
            "audit": audit,
        }
    )
    return snapshot


def digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def scripted_session(get: Get, post: Post, scenario_id: str, seed: int) -> list[dict[str, Any]]:
    """Run a scenario, then for every incident awaiting approval: propose an analyst action and
    reject it; then up to three rounds of approving the first evidence proposal and verifying
    (a failed verification re-assesses and can propose more); then two refused commands. Every
    response and a full snapshot after each incident are recorded."""
    steps: list[dict[str, Any]] = []

    def record(name: str, status: int, body: Any) -> None:
        steps.append({"step": name, "status": status, "body": _strip(body)})

    status, run = post("/api/simulations", {"scenario_id": scenario_id, "seed": seed})
    record("run", status, run)
    if status != 201:
        return steps
    generation = run["generation_id"]
    steps.append({"step": "snapshot:run", "snapshot": api_snapshot(get)})
    _, incidents = get("/api/incidents")
    for incident in incidents:
        if incident["investigation_state"] != "awaiting_approval":
            continue
        iid = incident["incident_id"]
        _, detail = get(f"/api/incidents/{iid}")
        status, created = post(
            f"/api/incidents/{iid}/actions",
            {
                "action_type": "disable_account",
                "target": "equivalence-analyst-target",
                "rationale": "equivalence check",
                "analyst": APPROVER,
                "generation_id": generation,
            },
        )
        record(f"create_action:{iid}", status, created)
        if status == 201:
            status, rejected = post(
                f"/api/actions/{created['action_id']}/reject",
                {"approver": APPROVER, "reason": "not needed", "generation_id": generation},
            )
            record(f"reject:{iid}", status, rejected)
        for round_ in range(3):  # a failed verification re-assesses and may propose more
            _, detail = get(f"/api/incidents/{iid}")
            proposed = sorted(
                (
                    a
                    for a in detail["actions"]
                    if a["status"] == "proposed" and a["basis"] == "evidence"
                ),
                key=lambda a: a["action_id"],
            )
            if not proposed:
                break
            status, approved = post(
                f"/api/actions/{proposed[0]['action_id']}/approve",
                {"approver": APPROVER, "reason": "scripted", "generation_id": generation},
            )
            record(f"approve:{iid}:{round_}", status, approved)
            status, verified = post(f"/api/incidents/{iid}/verify", {"generation_id": generation})
            record(f"verify:{iid}:{round_}", status, verified)
            if status == 200 and verified["result"]["passed"]:
                break
        steps.append({"step": f"snapshot:{iid}", "snapshot": api_snapshot(get)})
    status, refused = post(
        "/api/actions/does-not-exist/approve",
        {"approver": APPROVER, "reason": "", "generation_id": generation},
    )
    record("refused:unknown-action", status, refused)
    status, refused = post(
        "/api/actions/does-not-exist/approve",
        {"approver": APPROVER, "reason": "", "generation_id": "stale-generation"},
    )
    record("refused:stale-generation", status, refused)
    return steps


def canonical_results(events: Iterable[Event], investigator: Investigator) -> dict[str, Any]:
    """What a run concluded, independent of deployment: every event in order, every detection,
    and every incident with its verdict, ranked hypotheses and proposed actions. These are the
    pipeline outputs the Phase 2 scores are computed from; the scores also use each detection's
    trigger event, emission counts and the response paths, which scripts/compose_equivalence.py
    compares separately (``--metrics``)."""
    incidents = []
    for incident_id, incident in investigator.incidents.items():
        verdict = investigator.verdicts.get(incident_id)
        incidents.append(
            {
                "incident_id": incident_id,
                "detection_ids": list(incident.detection_ids),
                "event_ids": list(incident.event_ids),
                "first_seen": incident.first_seen.isoformat(),
                "investigation_state": incident.investigation_state.value,
                "verdict": verdict.value if verdict else None,
                "hypotheses": [
                    [h.template_id, h.score] for h in investigator.hypotheses.get(incident_id, [])
                ],
                "actions": sorted(
                    [a.action_type.value, a.target, a.basis.value, a.status.value]
                    for a in investigator.incident_actions(incident_id)
                ),
            }
        )
    return {
        "events": [e.event_id for e in events],
        "detections": sorted(
            (d.model_dump(mode="json") for d in investigator.detections.values()),
            key=lambda d: str(d["detection_id"]),
        ),
        "incidents": sorted(incidents, key=lambda i: str(i["incident_id"])),
    }
