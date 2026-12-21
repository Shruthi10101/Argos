import logging
import os
from functools import lru_cache

from dotenv import load_dotenv
from openai import OpenAI, OpenAIError

load_dotenv()

DEFAULT_MODEL = "gpt-4.1-mini"

logger = logging.getLogger(__name__)

# Fixed, client-safe messages. Provider error text can contain request IDs, organisation
# details or partially masked keys, so it is never put in these messages or in logs.
NOT_CONFIGURED_MESSAGE = "OPENAI_API_KEY is not set. Add it to backend/.env or the environment."
REQUEST_FAILED_MESSAGE = "The LLM provider request failed. Try again later."


class LLMUnavailableError(RuntimeError):
    """Raised when the LLM provider is not configured or a request fails.

    str(exc) is always one of the fixed messages above and is safe to return to API
    clients. The original provider exception is available only as __cause__.
    """


@lru_cache(maxsize=1)
def get_client() -> OpenAI:
    # Created lazily so the API can start (and tests can run) without a key.
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise LLMUnavailableError(NOT_CONFIGURED_MESSAGE)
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
        # Log the type and HTTP status only; never the provider's message.
        logger.warning(
            "LLM request failed: %s (status=%s)",
            type(exc).__name__,
            getattr(exc, "status_code", None),
        )
        raise LLMUnavailableError(REQUEST_FAILED_MESSAGE) from exc

    return response.choices[0].message.content or ""
