from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import llm_client
import main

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
    """Tests never use a real LLM key, even if backend/.env defines one.

    llm_client calls load_dotenv() at import time, so a developer's real key would
    otherwise be in os.environ. Together with pytest-socket (--disable-socket) this
    guarantees the suite cannot make paid API calls.
    """
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    llm_client.get_client.cache_clear()
    yield
    llm_client.get_client.cache_clear()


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
    main._request_log.clear()
    return TestClient(main.app)
