"""Microsoft Agent Framework adapter for Google Gemini."""

import os
from pathlib import Path

from pydantic import SecretStr

from secagent.actions.scope_manager import get_active_scope, validate_target_in_active_scope
from secagent.actions.system import get_security_tool_inventory
from secagent.config import Settings, settings


class GeminiConfigurationError(RuntimeError):
    """Raised when Gemini cannot be configured safely."""


def load_system_prompt() -> str:
    """Load the packaged system prompt used by the agent."""
    prompt_path = Path(__file__).resolve().parents[1] / "prompt.txt"
    try:
        prompt = prompt_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise GeminiConfigurationError(
            f"Unable to read the system prompt at {prompt_path}"
        ) from exc
    if not prompt:
        raise GeminiConfigurationError("The system prompt is empty")
    return prompt


def create_gemini_agent(config: Settings = settings):
    """Create a Gemini-backed agent with read-only inventory and scope tools."""
    if not config.google_api_key:
        raise GeminiConfigurationError(
            "GOOGLE_API_KEY is not configured. Set it in .env or the environment."
        )

    # google-genai 3.x defaults to v1, but Gemini function calling requires v1beta.
    # Set this before importing/initializing the SDK client. SecAgent depends on tools.
    os.environ["GOOGLE_GENAI_API_VERSION"] = "v1beta"

    # Import lazily so non-AI commands remain usable if provider installation is broken.
    try:
        from agent_framework import Agent
        from agent_framework.gemini import GeminiChatClient
    except ImportError as exc:
        raise GeminiConfigurationError(
            "Microsoft Agent Framework Gemini packages are unavailable. Run uv sync."
        ) from exc

    api_key: SecretStr = config.google_api_key
    client = GeminiChatClient(
        api_key=api_key.get_secret_value(),
        model=config.google_model,
    )
    return Agent(
        client=client,
        name="SecAgent",
        instructions=load_system_prompt(),
        tools=[
            get_security_tool_inventory,
            get_active_scope,
            validate_target_in_active_scope,
        ],
    )
