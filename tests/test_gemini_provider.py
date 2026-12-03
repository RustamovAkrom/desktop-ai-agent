import pytest
from pydantic import SecretStr

from secagent.config import Settings
from secagent.providers.gemini import (
    GeminiConfigurationError,
    create_gemini_agent,
    load_system_prompt,
)


def test_system_prompt_is_packaged_and_non_empty() -> None:
    prompt = load_system_prompt()
    assert "authorized cybersecurity assessment" in prompt
    assert "Never claim that you scanned" in prompt


def test_gemini_agent_requires_api_key() -> None:
    config = Settings(
        _env_file=None,
        google_api_key=None,
        google_model="gemini-2.5-flash-lite",
    )

    with pytest.raises(GeminiConfigurationError, match="GOOGLE_API_KEY"):
        create_gemini_agent(config)


def test_gemini_secret_repr_is_redacted() -> None:
    secret = SecretStr("test-secret")
    assert "test-secret" not in repr(secret)
