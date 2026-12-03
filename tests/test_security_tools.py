import shutil
import sys
from pathlib import Path

import pytest

from secagent.actions.security_tools import (
    _httpx_arguments,
    _nmap_arguments,
    _whatweb_arguments,
    register_builtin_security_tools,
)
from secagent.core.tool_registry import ToolRegistry


def test_nmap_uses_only_fixed_profiles_and_argument_array() -> None:
    args = _nmap_arguments("example.com", {"profile": "top-100"})

    assert args[0:4] == ("-n", "-sT", "-sV", "--version-light")
    assert "--top-ports" in args
    assert args[args.index("--top-ports") + 1] == "100"
    assert args[-1] == "example.com"
    assert "shell" not in args


def test_nmap_rejects_arbitrary_profile_or_flags() -> None:
    with pytest.raises(ValueError, match="top-100 or top-1000"):
        _nmap_arguments("example.com", {"profile": "--script=all"})


def test_httpx_has_bounded_single_target_probe() -> None:
    args = _httpx_arguments("example.com", {})

    assert args[0:2] == ("-u", "example.com")
    assert "-json" in args
    assert "-tech-detect" in args
    assert "-rate-limit" in args
    assert args[args.index("-max-redirects") + 1] == "0"
    assert args[args.index("-threads") + 1] == "1"


def test_whatweb_disables_redirects_and_uses_json_stdout(monkeypatch) -> None:
    monkeypatch.setattr(Path, "exists", lambda self: True)
    args = _whatweb_arguments("example.com", {})

    assert "--max-redirects=0" in args
    assert "--max-threads=1" in args
    assert "--log-json=/dev/stdout" in args


def test_builtin_registry_registers_only_available_tools(monkeypatch) -> None:
    available = {"nmap": str(Path(sys.executable)), "httpx": None, "whatweb": None}
    monkeypatch.setattr(shutil, "which", lambda name: available.get(name))
    monkeypatch.setattr("secagent.core.tool_registry.os.access", lambda path, mode: True)

    registry = ToolRegistry()
    registered = register_builtin_security_tools(registry)

    assert registered == ("nmap",)
    assert registry.get("nmap") is not None
    assert registry.get("httpx") is None
    assert registry.get("whatweb") is None
