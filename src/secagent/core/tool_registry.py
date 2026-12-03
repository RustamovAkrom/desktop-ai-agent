"""In-memory allowlist of trusted security tool adapters."""

import os
import re

from secagent.core.tool_contract import ToolDefinition, ToolRisk

_TOOL_NAME = re.compile(r"^[a-z][a-z0-9-]{1,63}$")


class ToolRegistry:
    """Stores only explicitly registered tool definitions."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, tool: ToolDefinition) -> None:
        name = tool.name.strip().lower()
        if not _TOOL_NAME.fullmatch(name):
            raise ValueError(f"Invalid tool name: {tool.name!r}")
        if name in self._tools:
            raise ValueError(f"Tool {name!r} is already registered")
        if not isinstance(tool.risk, ToolRisk):
            raise ValueError("Tool risk must be a ToolRisk value")
        if not callable(tool.argument_builder):
            raise ValueError("Tool argument builder must be callable")
        if not tool.description.strip():
            raise ValueError("Tool description cannot be empty")
        if tool.timeout_seconds <= 0 or tool.timeout_seconds > 300:
            raise ValueError("Tool timeout must be greater than 0 and at most 300 seconds")
        if tool.max_output_bytes < 1 or tool.max_output_bytes > 5_000_000:
            raise ValueError("Tool output limit must be between 1 byte and 5 MB")

        executable = tool.executable.expanduser().resolve()
        if not executable.is_file():
            raise ValueError(f"Tool executable does not exist: {executable}")
        if not os.access(executable, os.X_OK):
            raise ValueError(f"Tool executable is not executable: {executable}")

        self._tools[name] = ToolDefinition(
            name=name,
            description=tool.description.strip(),
            executable=executable,
            risk=tool.risk,
            argument_builder=tool.argument_builder,
            timeout_seconds=tool.timeout_seconds,
            max_output_bytes=tool.max_output_bytes,
        )

    def get(self, name: str) -> ToolDefinition | None:
        return self._tools.get(name.strip().lower())

    def all(self) -> tuple[ToolDefinition, ...]:
        return tuple(self._tools[name] for name in sorted(self._tools))
