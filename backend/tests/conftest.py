"""Shared fixtures and the test-isolation setup.

Isolation boundary: what this suite guarantees, and what it does not
--------------------------------------------------------------------
Guaranteed inside the pytest process:

* ``.env`` files are never loaded. ``PYTHON_DOTENV_DISABLED=1`` is set below *before* any
  application module is imported (``llm_client`` calls ``load_dotenv()`` at import time).
* ``OPENAI_API_KEY`` is removed from the environment before application imports, re-checked
  after collection (``pytest_collection_finish``, which fails the run if any import put it
  back), and removed again around every test (``no_llm_credentials``).
* While each test runs (setup, call, teardown), pytest-socket (``--disable-socket``) blocks
  Python-level creation of non-Unix sockets and DNS lookups.

Not guaranteed:

* Network access during collection or import. pytest-socket only blocks per test, so
  application modules must not do network I/O at import time (the OpenAI client is created
  lazily, inside ``get_client()``).
* Subprocesses started by a test, and native extensions that bypass Python's ``socket`` module.
  Unix domain sockets are allowed, because asyncio needs them.
* Credentials other than ``OPENAI_API_KEY`` (for example cloud credentials in the home directory)
  are not removed.
* Anything outside pytest. Running the API directly (``uvicorn``) loads ``backend/.env`` as normal.
"""

import os

# --- Must run before any application import (see the docstring above). ---------------------
os.environ["PYTHON_DOTENV_DISABLED"] = "1"
os.environ.pop("OPENAI_API_KEY", None)

from pathlib import Path

import pytest
from argos_api.platform import Platform
from fastapi.testclient import TestClient

import llm_client
import main

CREDENTIAL_VARS = ("OPENAI_API_KEY",)

# Tests may monkeypatch llm_client.get_client; keep the real cached function for cache resets.
_real_get_client = llm_client.get_client


def pytest_collection_finish(session):
    """Fail the run if any test module or application import re-introduced credentials."""
    leaked = [name for name in CREDENTIAL_VARS if name in os.environ]
    if leaked or os.environ.get("PYTHON_DOTENV_DISABLED") != "1":
        raise pytest.UsageError(
            f"Test isolation broken after collection: credentials present={leaked}, "
            f"PYTHON_DOTENV_DISABLED={os.environ.get('PYTHON_DOTENV_DISABLED')!r}. "
            "Something loaded a .env file or set a key at import time."
        )


SAMPLE_DIR = Path(__file__).resolve().parents[2] / "sample-data"

FAKE_REPORT = (
    "Executive Summary:\n"
    "An attacker gained access to the admin account.\n"
    "Technical Summary:\n"
    "Repeated failed SSH logins were followed by a successful login."
)

FAKE_REMEDIATION = (
    "Containment:\n"
    "- Disable the compromised admin account\n"
    "- Block IP 185.220.101.45 at the firewall\n"
    "1. Remove unauthorized SSH keys\n"
    "2) Reimage the affected host\n"
    "• Enforce MFA on admin accounts\n"
    "* Rotate all exposed credentials\n"
)


@pytest.fixture(autouse=True)
def no_llm_credentials(monkeypatch):
    """Per-test layer: remove credentials even if an earlier test or fixture set them."""
    for name in CREDENTIAL_VARS:
        monkeypatch.delenv(name, raising=False)
    _real_get_client.cache_clear()
    yield
    _real_get_client.cache_clear()


def load_sample(name: str) -> str:
    return (SAMPLE_DIR / name).read_text()


@pytest.fixture
def brute_force_logs():
    return load_sample("brute_force_attack.txt")


@pytest.fixture
def fake_llm(monkeypatch):
    """Replace every agent's LLM call with canned responses (no network, no key)."""
    calls = []

    def fake_call(system_prompt, user_prompt):
        calls.append(system_prompt)
        if "report writer" in system_prompt:
            return FAKE_REPORT
        if "remediation" in system_prompt:
            return FAKE_REMEDIATION
        return "Threat analysis: credential brute force followed by C2 traffic."

    for module in ("agents.threat_agent", "agents.remediation_agent", "agents.report_agent"):
        monkeypatch.setattr(f"{module}.call_llm", fake_call)
    return calls


@pytest.fixture
def client():
    """API client with a fresh rate-limit window and a fresh in-memory platform."""
    main._request_log.clear()
    main.app.state.platform = Platform()
    return TestClient(main.app)
