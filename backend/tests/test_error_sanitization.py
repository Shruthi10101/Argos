"""Provider errors must never reach API clients or logs verbatim.

OpenAI error messages can include request IDs, organisation names and partially masked keys.
These tests plant a canary in the provider error and check that it does not escape.
"""

import logging
from types import SimpleNamespace

import httpx
import openai
import pytest
from fastapi.testclient import TestClient

import llm_client
import main

CANARY = "sk-proj-CANARY-0123456789 org-CANARY req_CANARY"
OPENAI_URL = "https://api.openai.com/v1/chat/completions"


def _auth_error() -> openai.OpenAIError:
    response = httpx.Response(401, request=httpx.Request("POST", OPENAI_URL))
    return openai.AuthenticationError(
        f"Incorrect API key provided: {CANARY}", response=response, body=None
    )


def _connection_error() -> openai.OpenAIError:
    return openai.APIConnectionError(
        message=f"Connection failed: {CANARY}", request=httpx.Request("POST", OPENAI_URL)
    )


def _generic_error() -> openai.OpenAIError:
    return openai.OpenAIError(f"Unexpected provider failure: {CANARY}")


PROVIDER_ERRORS = [_auth_error, _connection_error, _generic_error]


def _failing_client(error: openai.OpenAIError) -> SimpleNamespace:
    def create(**_kwargs):
        raise error

    return SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))


@pytest.mark.parametrize("make_error", PROVIDER_ERRORS)
def test_llm_client_replaces_provider_message(monkeypatch, caplog, make_error):
    error = make_error()
    monkeypatch.setattr(llm_client, "get_client", lambda: _failing_client(error))

    with caplog.at_level(logging.DEBUG), pytest.raises(llm_client.LLMUnavailableError) as raised:
        llm_client.call_llm("system", "user")

    assert str(raised.value) == llm_client.REQUEST_FAILED_MESSAGE
    assert raised.value.__cause__ is error  # kept for debugging, not exposed
    assert "CANARY" not in caplog.text
    assert type(error).__name__ in caplog.text


@pytest.mark.parametrize("make_error", PROVIDER_ERRORS)
def test_analyze_returns_generic_503_for_provider_errors(
    client, monkeypatch, caplog, brute_force_logs, make_error
):
    monkeypatch.setattr(llm_client, "get_client", lambda: _failing_client(make_error()))

    with caplog.at_level(logging.DEBUG):
        response = client.post("/analyze", json={"logs": brute_force_logs, "llm_narrative": True})

    assert response.status_code == 503
    assert response.json() == {"detail": llm_client.REQUEST_FAILED_MESSAGE}
    assert "CANARY" not in response.text
    assert "CANARY" not in caplog.text


def test_analyze_missing_key_message_is_fixed(client, brute_force_logs):
    response = client.post("/analyze", json={"logs": brute_force_logs, "llm_narrative": True})

    assert response.status_code == 503
    assert response.json() == {"detail": llm_client.NOT_CONFIGURED_MESSAGE}


def test_unexpected_errors_return_opaque_500(monkeypatch, brute_force_logs):
    def explode(*_args):
        raise RuntimeError(f"internal detail {CANARY}")

    monkeypatch.setattr("agents.report_agent.call_llm", explode)
    main._request_log.clear()
    response = TestClient(main.app, raise_server_exceptions=False).post(
        "/analyze", json={"logs": brute_force_logs, "llm_narrative": True}
    )

    assert response.status_code == 500
    assert "CANARY" not in response.text
