import asyncio
import sys
from pathlib import Path

import pytest

from secagent.actions.audit import AuditLogger
from secagent.actions.scope_manager import ScopeManager
from secagent.core.execution_policy import ExecutionDeniedError, ExecutionPolicy
from secagent.core.tool_contract import ToolDefinition, ToolRisk
from secagent.core.tool_executor import (
    ExecutionStatus,
    ToolExecutor,
    ToolValidationError,
)
from secagent.core.tool_registry import ToolRegistry


def _make_executor(tmp_path: Path, *, risk: ToolRisk = ToolRisk.PASSIVE):
    scope_manager = ScopeManager(tmp_path / "scope.json")
    scope_manager.activate(("example.com",))
    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            name="test-tool",
            description="Test-only Python subprocess",
            executable=Path(sys.executable),
            risk=risk,
            argument_builder=lambda target, params: (
                "-c",
                "print(" + repr(target) + ")",
            ),
            timeout_seconds=2,
        )
    )
    executor = ToolExecutor(
        registry,
        ExecutionPolicy(scope_manager),
        AuditLogger(tmp_path / "audit.jsonl"),
    )
    return executor, scope_manager


def test_executor_runs_only_registered_executable_and_audits(tmp_path) -> None:
    executor, _ = _make_executor(tmp_path)

    result = asyncio.run(executor.execute("test-tool", "EXAMPLE.com"))

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.stdout.strip() == "example.com"
    audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "tool.execution.started" in audit
    assert "tool.execution.finished" in audit


def test_active_tool_requires_explicit_approval(tmp_path) -> None:
    executor, _ = _make_executor(tmp_path, risk=ToolRisk.ACTIVE)

    with pytest.raises(ExecutionDeniedError, match="requires explicit approval"):
        asyncio.run(executor.execute("test-tool", "example.com"))


def test_out_of_scope_target_is_rejected_before_process_start(tmp_path) -> None:
    executor, _ = _make_executor(tmp_path)

    with pytest.raises(ExecutionDeniedError, match="outside the configured scope"):
        asyncio.run(executor.execute("test-tool", "outside.example"))


def test_expired_scope_is_rejected(tmp_path) -> None:
    executor, manager = _make_executor(tmp_path)
    manager.clear()

    with pytest.raises(ExecutionDeniedError, match="No active authorized target scope"):
        asyncio.run(executor.execute("test-tool", "example.com"))


def test_unregistered_tool_is_rejected(tmp_path) -> None:
    executor, _ = _make_executor(tmp_path)

    with pytest.raises(ToolValidationError, match="not registered"):
        asyncio.run(executor.execute("not-registered", "example.com"))


def test_tool_arguments_reject_null_bytes(tmp_path) -> None:
    executor, _ = _make_executor(tmp_path)
    tool = executor.registry.get("test-tool")
    assert tool is not None

    with pytest.raises(ToolValidationError, match="without null bytes"):
        executor._build_arguments(
            ToolDefinition(
                name=tool.name,
                description=tool.description,
                executable=tool.executable,
                risk=tool.risk,
                argument_builder=lambda target, params: ("bad\x00arg",),
            ),
            "example.com",
            {},
        )


def test_tool_timeout_is_enforced(tmp_path) -> None:
    executor, _ = _make_executor(tmp_path)
    tool = executor.registry.get("test-tool")
    assert tool is not None
    executor.registry = ToolRegistry()
    executor.registry.register(
        ToolDefinition(
            name="test-tool",
            description="Timeout test",
            executable=Path(sys.executable),
            risk=ToolRisk.PASSIVE,
            argument_builder=lambda target, params: ("-c", "import time; time.sleep(1)"),
            timeout_seconds=0.05,
        )
    )

    result = asyncio.run(executor.execute("test-tool", "example.com"))

    assert result.status is ExecutionStatus.TIMED_OUT


def test_active_tool_runs_after_explicit_approval(tmp_path) -> None:
    executor, _ = _make_executor(tmp_path, risk=ToolRisk.ACTIVE)

    result = asyncio.run(executor.execute("test-tool", "example.com", approved=True))

    assert result.status is ExecutionStatus.SUCCEEDED


def test_stdout_is_capped_without_losing_process_result(tmp_path) -> None:
    executor, _ = _make_executor(tmp_path)
    executor.registry = ToolRegistry()
    executor.registry.register(
        ToolDefinition(
            name="test-tool",
            description="Output cap test",
            executable=Path(sys.executable),
            risk=ToolRisk.PASSIVE,
            argument_builder=lambda target, params: ("-c", "print('x' * 10000)"),
            max_output_bytes=128,
        )
    )

    result = asyncio.run(executor.execute("test-tool", "example.com"))

    assert result.status is ExecutionStatus.SUCCEEDED
    assert len(result.stdout.encode("utf-8")) == 128
    assert result.stdout_truncated is True


def test_registry_rejects_untyped_risk_value(tmp_path) -> None:
    registry = ToolRegistry()
    with pytest.raises(ValueError, match="Tool risk must be a ToolRisk"):
        registry.register(
            ToolDefinition(
                name="unsafe-risk",
                description="Invalid risk type",
                executable=Path(sys.executable),
                risk="active",  # type: ignore[arg-type]
                argument_builder=lambda target, params: (),
            )
        )
