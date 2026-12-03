"""Controlled subprocess execution for registered security tools."""

import asyncio
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from secagent.actions.audit import AuditLogger
from secagent.core.execution_policy import ExecutionDeniedError, ExecutionPolicy
from secagent.core.tool_contract import ToolDefinition
from secagent.core.tool_registry import ToolRegistry


class ExecutionStatus(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


class ToolValidationError(ValueError):
    """Raised when a tool adapter produces invalid process arguments."""


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    tool_name: str
    target: str
    status: ExecutionStatus
    return_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    stdout_truncated: bool = False
    stderr_truncated: bool = False


class ToolExecutor:
    """Execute registered tools without a shell and under a deterministic policy."""

    def __init__(
        self,
        registry: ToolRegistry,
        policy: ExecutionPolicy,
        audit_logger: AuditLogger,
    ) -> None:
        self.registry = registry
        self.policy = policy
        self.audit_logger = audit_logger

    async def execute(
        self,
        tool_name: str,
        target: str,
        parameters: Mapping[str, object] | None = None,
        *,
        approved: bool = False,
    ) -> ExecutionResult:
        tool = self.registry.get(tool_name)
        if tool is None:
            raise ToolValidationError(f"Tool {tool_name!r} is not registered")

        normalized_target = self.policy.authorize(tool, target, approved=approved)
        argv = self._build_arguments(tool, normalized_target, parameters or {})
        self.audit_logger.record(
            "tool.execution.started",
            "approved",
            details={
                "tool": tool.name,
                "target": normalized_target,
                "risk": tool.risk.value,
                "argument_count": len(argv),
            },
        )

        started = time.monotonic()
        try:
            process = await asyncio.create_subprocess_exec(
                str(tool.executable),
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self._safe_environment(),
            )
            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    process.communicate(),
                    timeout=tool.timeout_seconds,
                )
                status = (
                    ExecutionStatus.SUCCEEDED
                    if process.returncode == 0
                    else ExecutionStatus.FAILED
                )
            except TimeoutError:
                process.kill()
                stdout_bytes, stderr_bytes = await process.communicate()
                status = ExecutionStatus.TIMED_OUT

            duration_ms = int((time.monotonic() - started) * 1000)
            stdout, stdout_truncated = self._decode_limited(
                stdout_bytes, tool.max_output_bytes
            )
            stderr, stderr_truncated = self._decode_limited(
                stderr_bytes, tool.max_output_bytes
            )
            result = ExecutionResult(
                tool_name=tool.name,
                target=normalized_target,
                status=status,
                return_code=process.returncode,
                stdout=stdout,
                stderr=stderr,
                duration_ms=duration_ms,
                stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            )
        except OSError as exc:
            duration_ms = int((time.monotonic() - started) * 1000)
            result = ExecutionResult(
                tool_name=tool.name,
                target=normalized_target,
                status=ExecutionStatus.FAILED,
                return_code=None,
                stdout="",
                stderr=f"Unable to start tool: {type(exc).__name__}",
                duration_ms=duration_ms,
            )

        self.audit_logger.record(
            "tool.execution.finished",
            result.status.value,
            details={
                "tool": result.tool_name,
                "target": result.target,
                "return_code": result.return_code,
                "duration_ms": result.duration_ms,
                "stdout_truncated": result.stdout_truncated,
                "stderr_truncated": result.stderr_truncated,
            },
        )
        return result

    @staticmethod
    def _build_arguments(
        tool: ToolDefinition,
        target: str,
        parameters: Mapping[str, object],
    ) -> tuple[str, ...]:
        try:
            raw_arguments = tool.argument_builder(target, parameters)
            arguments = tuple(raw_arguments)
        except Exception as exc:
            raise ToolValidationError(
                f"Invalid parameters for tool {tool.name!r}"
            ) from exc

        if len(arguments) > 128:
            raise ToolValidationError("Tool argument count exceeds the 128 argument limit")
        if any(not isinstance(item, str) or "\x00" in item for item in arguments):
            raise ToolValidationError("Tool arguments must be strings without null bytes")
        if sum(len(item) for item in arguments) > 16_384:
            raise ToolValidationError("Tool arguments exceed the 16 KB limit")
        return arguments

    @staticmethod
    def _decode_limited(data: bytes, limit: int) -> tuple[str, bool]:
        truncated = len(data) > limit
        return data[:limit].decode("utf-8", errors="replace"), truncated

    @staticmethod
    def _safe_environment() -> dict[str, str]:
        """Avoid passing API keys and unrelated application secrets to child tools."""
        environment = {"PATH": os.defpath}
        for key in ("LANG", "LC_ALL", "LC_CTYPE", "HOME", "TMPDIR"):
            value = os.environ.get(key)
            if value:
                environment[key] = value
        return environment


__all__ = [
    "ExecutionDeniedError",
    "ExecutionResult",
    "ExecutionStatus",
    "ToolExecutor",
    "ToolValidationError",
]
