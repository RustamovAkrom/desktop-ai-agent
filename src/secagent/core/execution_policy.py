"""Deterministic authorization checks performed immediately before execution."""

from secagent.actions.scope_manager import ScopeConfigurationError, ScopeManager
from secagent.core.tool_contract import ToolDefinition, ToolRisk


class ExecutionDeniedError(PermissionError):
    """Raised when an execution request fails the local security policy."""


class ExecutionPolicy:
    """Enforces target scope and explicit approval independently of the LLM."""

    def __init__(self, scope_manager: ScopeManager) -> None:
        self.scope_manager = scope_manager

    def authorize(self, tool: ToolDefinition, target: str, *, approved: bool) -> str:
        if tool.risk is ToolRisk.ACTIVE and not approved:
            raise ExecutionDeniedError(
                f"Tool {tool.name!r} performs active testing and requires explicit approval"
            )

        try:
            scope = self.scope_manager.load()
            if scope is None or not scope.is_active:
                raise ExecutionDeniedError("No active authorized target scope")
            return scope.validate(target)
        except ScopeConfigurationError as exc:
            raise ExecutionDeniedError("Unable to verify target scope; execution denied") from exc
        except ValueError as exc:
            raise ExecutionDeniedError(str(exc)) from exc
