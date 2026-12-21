import os
import time
from collections import defaultdict, deque

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from llm_client import LLMUnavailableError
from orchestrator import analyze_incident
from schemas import ArgosResponse, LogRequest

app = FastAPI(
    title="Argos API",
    description="Multi-agent AI incident response system",
    version="1.1.0",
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

# Simple in-memory per-IP rate limit so a public demo can't run up the OpenAI bill.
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
    client_id = request.client.host if request.client else "unknown"
    check_rate_limit(client_id)

    try:
        return analyze_incident(payload.logs)
    except LLMUnavailableError as exc:
        # str(exc) is a fixed, client-safe message (see llm_client); provider details stay
        # on exc.__cause__. Covered by tests/test_error_sanitization.py.
        raise HTTPException(status_code=503, detail=str(exc)) from exc
