import pytest

import llm_client


def test_missing_api_key_raises_clear_error(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    llm_client.get_client.cache_clear()

    with pytest.raises(llm_client.LLMUnavailableError, match="OPENAI_API_KEY"):
        llm_client.call_llm("system", "user")

    llm_client.get_client.cache_clear()
