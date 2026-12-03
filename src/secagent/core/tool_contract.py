"""Typed contracts for explicitly registered security tools."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class ToolRisk(StrEnum):
    """Execution risk used by the policy gate."""

    PASSIVE = "passive"
    ACTIVE = "active"


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    """A trusted local adapter for one fixed executable.

    The argument builder is application/plugin code, never an LLM-provided command.
    It must return argv entries only; shell parsing is never performed.
    """

    name: str
    description: str
    executable: Path
    risk: ToolRisk
    argument_builder: Callable[[str, Mapping[str, object]], Sequence[str]]
    timeout_seconds: float = 30.0
    max_output_bytes: int = 256_000
