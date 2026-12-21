"""Guardrails that keep the test suite offline and free.

These tests prove the protections are active rather than assuming they are.
"""

import os
import socket

import pytest
from pytest_socket import SocketBlockedError

import llm_client


def test_outbound_network_is_blocked():
    with pytest.raises(SocketBlockedError):
        socket.create_connection(("127.0.0.1", 9), timeout=0.1)


def test_llm_credentials_are_stripped():
    assert "OPENAI_API_KEY" not in os.environ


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
