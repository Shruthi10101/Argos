"""Guardrails that keep the test suite offline and free.

These tests prove the protections are active rather than assuming they are. The isolation
boundary they enforce is documented in tests/conftest.py.
"""

import os
import socket

import dotenv
import pytest
from pytest_socket import SocketBlockedError

import llm_client
from tests import conftest


def test_outbound_network_is_blocked():
    with pytest.raises(SocketBlockedError):
        socket.create_connection(("127.0.0.1", 9), timeout=0.1)


def test_llm_credentials_are_stripped():
    assert "OPENAI_API_KEY" not in os.environ


def test_dotenv_is_disabled_before_application_imports():
    assert os.environ.get("PYTHON_DOTENV_DISABLED") == "1"
    # llm_client must use python-dotenv's own loader, which honours the flag.
    assert llm_client.load_dotenv is dotenv.load_dotenv


def test_dotenv_flag_prevents_loading_a_real_file(tmp_path, monkeypatch):
    """Guards against a python-dotenv upgrade silently dropping PYTHON_DOTENV_DISABLED."""
    env_file = tmp_path / ".env"
    env_file.write_text("ARGOS_TEST_DOTENV_CANARY=leaked\nOPENAI_API_KEY=sk-canary\n")
    monkeypatch.delenv("ARGOS_TEST_DOTENV_CANARY", raising=False)

    assert dotenv.load_dotenv(env_file) is False
    assert "ARGOS_TEST_DOTENV_CANARY" not in os.environ
    assert "OPENAI_API_KEY" not in os.environ


def test_collection_check_fails_when_a_key_leaks(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-leaked-at-import")
    with pytest.raises(pytest.UsageError, match="OPENAI_API_KEY"):
        conftest.pytest_collection_finish(session=None)


def test_collection_check_fails_when_dotenv_is_re_enabled(monkeypatch):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED")
    with pytest.raises(pytest.UsageError, match="PYTHON_DOTENV_DISABLED"):
        conftest.pytest_collection_finish(session=None)


def test_collection_check_passes_in_a_clean_environment():
    conftest.pytest_collection_finish(session=None)


def test_unmocked_llm_call_fails_closed():
    """An agent that forgets to mock the LLM gets a clear error, not a paid request."""
    with pytest.raises(llm_client.LLMUnavailableError):
        llm_client.call_llm("system", "user")


def test_llm_call_with_key_still_cannot_reach_network(monkeypatch):
    """Even with a (fake) key present, the socket block stops the request."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-a-real-key")
    llm_client.get_client.cache_clear()
    with pytest.raises(llm_client.LLMUnavailableError):
        llm_client.call_llm("system", "user")
