"""Application service for explicitly approved scanner execution."""

import asyncio
from dataclasses import dataclass
from typing import Any

from secagent.actions.audit import AuditLogger
from secagent.actions.scan_parsers import (
    parse_httpx_jsonl,
    parse_nmap_xml,
    parse_whatweb_json,
)
from secagent.actions.scope_manager import ScopeManager
from secagent.actions.security_tools import register_builtin_security_tools
from secagent.config import settings
from secagent.core.execution_policy import ExecutionPolicy
from secagent.core.tool_executor import (
    ExecutionResult,
    ExecutionStatus,
    ToolExecutor,
    ToolValidationError,
)
from secagent.core.tool_registry import ToolRegistry


@dataclass(frozen=True, slots=True)
class ScanReport:
    tool: str
    execution: ExecutionResult
    findings: Any | None


def create_tool_executor() -> ToolExecutor:
    registry = ToolRegistry()
    register_builtin_security_tools(registry)
    return ToolExecutor(
        registry=registry,
        policy=ExecutionPolicy(ScopeManager(settings.data_dir / "scope.json")),
        audit_logger=AuditLogger(settings.audit_log_path),
    )


async def run_scan(
    executor: ToolExecutor,
    tool_name: str,
    target: str,
    *,
    approved: bool,
    parameters: dict[str, object] | None = None,
) -> ScanReport:
    result = await executor.execute(
        tool_name,
        target,
        parameters,
        approved=approved,
    )
    if result.status is not ExecutionStatus.SUCCEEDED:
        return ScanReport(tool_name, result, None)
    if result.stdout_truncated:
        return ScanReport(tool_name, result, None)

    parsers = {
        "nmap": parse_nmap_xml,
        "httpx": parse_httpx_jsonl,
        "whatweb": parse_whatweb_json,
    }
    parser = parsers.get(tool_name)
    findings = parser(result.stdout) if parser else None
    return ScanReport(tool_name, result, findings)


async def run_web_recon(
    executor: ToolExecutor,
    target: str,
    *,
    approved: bool,
) -> tuple[ScanReport, ScanReport]:
    """Run HTTPX and WhatWeb concurrently against the same authorized host."""
    missing = [name for name in ("httpx", "whatweb") if executor.registry.get(name) is None]
    if missing:
        missing_text = ", ".join(missing)
        raise ToolValidationError(f"Required web tool(s) are not registered: {missing_text}")
    results = await asyncio.gather(
        run_scan(executor, "httpx", target, approved=approved),
        run_scan(executor, "whatweb", target, approved=approved),
        return_exceptions=True,
    )
    for result in results:
        if isinstance(result, BaseException):
            raise result
    return results[0], results[1]
