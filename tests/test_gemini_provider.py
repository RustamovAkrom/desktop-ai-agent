import os
import sys
from types import ModuleType

import pytest
from pydantic import SecretStr

from secagent.actions.scope_manager import get_active_scope, validate_target_in_active_scope
from secagent.actions.system import get_security_tool_inventory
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
    assert "validate_target_in_active_scope" in prompt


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


def test_gemini_agent_registers_only_read_only_tools(monkeypatch) -> None:
    captured: dict = {}

    class FakeAgent:
        def __init__(self, **kwargs) -> None:
            captured.update(kwargs)

    class FakeGeminiChatClient:
        def __init__(self, **kwargs) -> None:
            self.options = kwargs

    framework_module = ModuleType("agent_framework")
    framework_module.Agent = FakeAgent
    gemini_module = ModuleType("agent_framework.gemini")
    gemini_module.GeminiChatClient = FakeGeminiChatClient
    monkeypatch.setitem(sys.modules, "agent_framework", framework_module)
    monkeypatch.setitem(sys.modules, "agent_framework.gemini", gemini_module)
    monkeypatch.setenv("GOOGLE_GENAI_API_VERSION", "v1")

    config = Settings(
        _env_file=None,
        google_api_key="test-api-key",
        google_model="gemini-2.5-flash-lite",
    )

    create_gemini_agent(config)

    assert os.environ["GOOGLE_GENAI_API_VERSION"] == "v1beta"
    assert captured["tools"] == [
        get_security_tool_inventory,
        get_active_scope,
        validate_target_in_active_scope,
    ]
    assert captured["name"] == "SecAgent"
    assert isinstance(captured["client"], FakeGeminiChatClient)
