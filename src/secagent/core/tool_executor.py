"""Controlled subprocess execution for registered security tools."""

import asyncio
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import BinaryIO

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

        try:
            normalized_target = self.policy.authorize(tool, target, approved=approved)
        except ExecutionDeniedError as exc:
            self.audit_logger.record(
                "tool.execution.denied",
                "denied",
                details={"tool": tool.name, "target": target, "reason": str(exc)},
            )
            raise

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
            assert process.stdout is not None
            assert process.stderr is not None
            stdout_task = asyncio.create_task(
                self._read_limited(process.stdout, tool.max_output_bytes)
            )
            stderr_task = asyncio.create_task(
                self._read_limited(process.stderr, tool.max_output_bytes)
            )
            try:
                await asyncio.wait_for(process.wait(), timeout=tool.timeout_seconds)
                status = (
                    ExecutionStatus.SUCCEEDED
                    if process.returncode == 0
                    else ExecutionStatus.FAILED
                )
            except TimeoutError:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
                status = ExecutionStatus.TIMED_OUT
            except asyncio.CancelledError:
                if process.returncode is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                    await process.wait()
                await asyncio.gather(
                    stdout_task,
                    stderr_task,
                    return_exceptions=True,
                )
                raise

            (stdout_bytes, stdout_truncated), (stderr_bytes, stderr_truncated) = (
                await asyncio.gather(stdout_task, stderr_task)
            )
            duration_ms = int((time.monotonic() - started) * 1000)
            result = ExecutionResult(
                tool_name=tool.name,
                target=normalized_target,
                status=status,
                return_code=process.returncode,
                stdout=stdout_bytes.decode("utf-8", errors="replace"),
                stderr=stderr_bytes.decode("utf-8", errors="replace"),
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
            if isinstance(raw_arguments, (str, bytes)):
                raise TypeError("Argument builder must return a sequence of strings")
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
    async def _read_limited(
        stream: BinaryIO,
        limit: int,
    ) -> tuple[bytes, bool]:
        """Drain a pipe without retaining more than the configured output limit."""
        chunks: list[bytes] = []
        retained = 0
        truncated = False
        while chunk := await stream.read(64 * 1024):
            remaining = limit - retained
            if remaining > 0:
                kept = chunk[:remaining]
                chunks.append(kept)
                retained += len(kept)
            if len(chunk) > remaining:
                truncated = True
        return b"".join(chunks), truncated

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
