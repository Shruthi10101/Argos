import os
from functools import lru_cache

from dotenv import load_dotenv
from openai import OpenAI, OpenAIError

load_dotenv()

DEFAULT_MODEL = "gpt-4.1-mini"


class LLMUnavailableError(RuntimeError):
    """Raised when the LLM provider is not configured or a request fails."""


@lru_cache(maxsize=1)
def get_client() -> OpenAI:
    # Created lazily so the API can start (and tests can run) without a key.
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise LLMUnavailableError(
            "OPENAI_API_KEY is not set. Add it to backend/.env or the environment."
        )
    return OpenAI(api_key=api_key)


def call_llm(system_prompt: str, user_prompt: str) -> str:
    try:
        response = get_client().chat.completions.create(
            model=os.getenv("OPENAI_MODEL", DEFAULT_MODEL),
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.2,
        )
    except OpenAIError as exc:
        raise LLMUnavailableError(f"LLM request failed: {exc}") from exc

    return response.choices[0].message.content or ""
