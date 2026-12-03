"""Tests for live CLI response streaming."""

import asyncio
from io import StringIO
from types import SimpleNamespace

from rich.console import Console

import secagent.cli as cli


class FakeResponseStream:
    def __init__(self, updates, final_text: str = "") -> None:
        self.updates = updates
        self.final_text = final_text

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback) -> bool:
        return False

    async def __aiter__(self):
        for update in self.updates:
            yield update

    async def get_final_response(self):
        return SimpleNamespace(text=self.final_text)


class FakeAgent:
    def __init__(self, stream: FakeResponseStream) -> None:
        self.stream = stream
        self.call = None

    def run(self, message, *, session, stream=False):
        self.call = {
            "message": message,
            "session": session,
            "stream": stream,
        }
        return self.stream


def test_chat_streams_chunks_immediately_and_does_not_duplicate_final_text(monkeypatch):
    output = StringIO()
    monkeypatch.setattr(
        cli,
        "console",
        Console(file=output, force_terminal=False, color_system=None),
    )
    session = object()
    agent = FakeAgent(
        FakeResponseStream(
            [
                SimpleNamespace(text="Hello "),
                SimpleNamespace(text="from "),
                SimpleNamespace(text="SecAgent!"),
            ],
            final_text="Hello from SecAgent!",
        )
    )

    asyncio.run(cli._stream_agent_response(agent, "hi", session))

    assert output.getvalue() == "Hello from SecAgent!\n"
    assert agent.call == {"message": "hi", "session": session, "stream": True}


def test_chat_falls_back_to_final_text_when_stream_has_no_text(monkeypatch):
    output = StringIO()
    monkeypatch.setattr(
        cli,
        "console",
        Console(file=output, force_terminal=False, color_system=None),
    )
    agent = FakeAgent(FakeResponseStream([], final_text="Final response"))

    asyncio.run(cli._stream_agent_response(agent, "hi", object()))

    assert "Final response" in output.getvalue()
