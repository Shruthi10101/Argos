import os
import time
from collections import defaultdict, deque

from argos_api.analyze import run_batch, to_v1_response
from argos_api.live import create_live_router
from argos_api.platform import Platform
from argos_api.routes import create_router
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from agents.report_agent import run_report_agent
from llm_client import LLMUnavailableError
from schemas import ArgosResponse, LogRequest

app = FastAPI(
    title="Argos API",
    description=(
        "Evidence-driven security investigation (Phase 1 vertical slice). "
        "All response actions are simulated."
    ),
    version="2.0.0.dev1",
)

# Comma-separated list, e.g. "https://argos.onrender.com,http://localhost:5173".
# Defaults to "*" for local development.
allowed_origins = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "*").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# One in-process platform with in-memory adapters (Phase 1). Tests replace app.state.platform.
app.state.platform = Platform()
app.include_router(create_router(lambda: app.state.platform))
# Live incident updates (Server-Sent Events) for the UI; see argos_api/live.py.
app.include_router(
    create_live_router(
        lambda: app.state.platform.live, lambda: app.state.platform.generation_id
    )
)

# Phase 3: ARGOS_MODE=distributed serves the same routes from PostgreSQL, Kafka and Neo4j
# (argos_pipeline.api). Only the distributed service image installs argos-pipeline, and the
# import happens here, so the default in-process app neither needs nor loads it.
if os.getenv("ARGOS_MODE", "inprocess") == "distributed":
    from argos_pipeline.api import configure_distributed

    configure_distributed(app)

# Simple in-memory per-IP rate limit for /analyze (it can call a paid LLM when asked to).
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "10"))
_request_log: dict[str, deque] = defaultdict(deque)


def check_rate_limit(client_id: str) -> None:
    if RATE_LIMIT_PER_MINUTE <= 0:
        return
    now = time.monotonic()
    window = _request_log[client_id]
    while window and now - window[0] > 60:
        window.popleft()
    if len(window) >= RATE_LIMIT_PER_MINUTE:
        raise HTTPException(
            status_code=429,
            detail="Too many analyses from this address. Try again in a minute.",
        )
    window.append(now)


@app.get("/health")
def health():
    return {"status": "healthy", "service": "Argos"}


@app.post("/analyze", response_model=ArgosResponse)
def analyze(payload: LogRequest, request: Request):
    """Analyse pasted logs deterministically; the v1 response contract is unchanged.

    No LLM is called unless the request sets ``llm_narrative``. Then only the executive summary
    is LLM-written, from structured findings (not raw log lines), and is labelled as such.
    """
    client_id = request.client.host if request.client else "unknown"
    check_rate_limit(client_id)

    body = to_v1_response(run_batch(payload.logs))
    if payload.llm_narrative:
        try:
            narrative = run_report_agent(
                {"summary": body["triage_summary"], "indicators": body["indicators"]},
                {"mitre_mapping": body["mitre_mapping"]},
                body["risk"],
                body["remediation_steps"],
            )
        except LLMUnavailableError as exc:
            # str(exc) is a fixed, client-safe message (see llm_client); provider details stay
            # on exc.__cause__. Covered by tests/test_error_sanitization.py.
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        body["executive_summary"] = narrative["executive_summary"]
        body["narrative_source"] = "llm"
    return body
