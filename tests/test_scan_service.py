import asyncio
from types import SimpleNamespace

from secagent.actions.scan_service import run_web_recon
from secagent.core.tool_executor import ExecutionResult, ExecutionStatus


class FakeExecutor:
    def __init__(self, *, include_whatweb: bool = True) -> None:
        self.registry = SimpleNamespace(
            get=lambda name: (
                object()
                if name == "httpx" or (name == "whatweb" and include_whatweb)
                else None
            )
        )
        self.active = 0
        self.max_active = 0

    async def execute(self, tool_name, target, parameters=None, *, approved=False):
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        await asyncio.sleep(0.02)
        self.active -= 1
        stdout = (
            '{"url":"https://example.com","status_code":200}\n'
            if tool_name == "httpx"
            else '[{"target":"https://example.com","http_status":200,"plugins":{}}]'
        )
        return ExecutionResult(
            tool_name=tool_name,
            target=target,
            status=ExecutionStatus.SUCCEEDED,
            return_code=0,
            stdout=stdout,
            stderr="",
            duration_ms=20,
        )


def test_web_recon_runs_httpx_and_whatweb_concurrently() -> None:
    executor = FakeExecutor()

    reports = asyncio.run(run_web_recon(executor, "example.com", approved=True))

    assert [report.tool for report in reports] == ["httpx", "whatweb"]
    assert executor.max_active == 2
    assert reports[0].findings[0]["status_code"] == 200
    assert reports[1].findings[0]["http_status"] == 200


def test_web_recon_fails_before_start_when_tool_is_missing() -> None:
    import pytest

    from secagent.core.tool_executor import ToolValidationError

    executor = FakeExecutor(include_whatweb=False)

    with pytest.raises(ToolValidationError, match="whatweb"):
        asyncio.run(run_web_recon(executor, "example.com", approved=True))

    assert executor.active == 0
