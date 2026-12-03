"""Built-in, fixed-argument adapters for authorized security tools."""

import shutil
from collections.abc import Mapping
from pathlib import Path

from secagent.core.tool_contract import ToolDefinition, ToolRisk
from secagent.core.tool_registry import ToolRegistry


def _nmap_arguments(target: str, parameters: Mapping[str, object]) -> tuple[str, ...]:
    profile = parameters.get("profile", "top-100")
    profiles = {"top-100": "100", "top-1000": "1000"}
    if not isinstance(profile, str) or profile not in profiles:
        raise ValueError("Nmap profile must be top-100 or top-1000")

    return (
        "-n",
        "-sT",
        "-sV",
        "--version-light",
        "--top-ports",
        profiles[profile],
        "--max-retries",
        "2",
        "--max-rate",
        "50",
        "--host-timeout",
        "180s",
        "--reason",
        "-oX",
        "-",
        target,
    )


def _httpx_arguments(target: str, _parameters: Mapping[str, object]) -> tuple[str, ...]:
    return (
        "-u",
        target,
        "-silent",
        "-json",
        "-no-color",
        "-status-code",
        "-title",
        "-tech-detect",
        "-timeout",
        "10",
        "-retries",
        "1",
        "-threads",
        "1",
        "-rate-limit",
        "2",
        "-max-redirects",
        "0",
    )


def _whatweb_arguments(target: str, _parameters: Mapping[str, object]) -> tuple[str, ...]:
    # WhatWeb's JSON logger accepts a filename. /dev/stdout avoids writing scan
    # artifacts to disk and is available on the supported Kali runtime.
    if not Path("/dev/stdout").exists():
        raise RuntimeError("WhatWeb JSON stdout mode requires a POSIX runtime")
    return (
        "--quiet",
        "--no-errors",
        "--color=never",
        "--max-threads=1",
        "--max-redirects=0",
        "--open-timeout=10",
        "--read-timeout=10",
        "--log-json=/dev/stdout",
        target,
    )


def register_builtin_security_tools(registry: ToolRegistry) -> tuple[str, ...]:
    """Register only installed, known tools with fixed argument builders."""
    specifications = (
        (
            "nmap",
            "TCP connect scan of the 100 or 1000 most common ports with light service detection",
            _nmap_arguments,
            240.0,
            1_000_000,
        ),
        (
            "httpx",
            "Single-target HTTP/HTTPS probe with status, title and technology metadata",
            _httpx_arguments,
            45.0,
            256_000,
        ),
        (
            "whatweb",
            "Single-target low-aggression web technology fingerprint",
            _whatweb_arguments,
            45.0,
            512_000,
        ),
    )
    registered: list[str] = []
    for name, description, builder, timeout, output_limit in specifications:
        executable = shutil.which(name)
        if executable is None:
            continue
        registry.register(
            ToolDefinition(
                name=name,
                description=description,
                executable=Path(executable),
                risk=ToolRisk.ACTIVE,
                argument_builder=builder,
                timeout_seconds=timeout,
                max_output_bytes=output_limit,
            )
        )
        registered.append(name)
    return tuple(registered)
