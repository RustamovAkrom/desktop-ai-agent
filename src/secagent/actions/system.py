"""Read-only inspection of the local Linux runtime."""

from dataclasses import dataclass
from pathlib import Path

import platform
import shutil


COMMON_SECURITY_TOOLS = ("nmap", "nuclei", "whatweb", "httpx")


@dataclass(frozen=True, slots=True)
class SystemInfo:
    operating_system: str
    distribution: str
    distribution_id: str
    kernel: str
    architecture: str
    python_version: str
    is_linux: bool
    is_kali: bool
    is_wsl: bool
    available_tools: dict[str, str | None]


def _distribution_info() -> tuple[str, str]:
    if not hasattr(platform, "freedesktop_os_release"):
        return platform.system(), ""

    try:
        release = platform.freedesktop_os_release()
    except OSError:
        return platform.system(), ""

    return release.get("PRETTY_NAME", platform.system()), release.get("ID", "").lower()


def _is_wsl() -> bool:
    release = platform.release().lower()
    if "microsoft" in release or "wsl" in release:
        return True

    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8").lower()
    except OSError:
        return False


def inspect_system() -> SystemInfo:
    """Inspect OS metadata and locate common tools; never executes those tools."""
    distribution, distribution_id = _distribution_info()
    is_linux = platform.system() == "Linux"

    return SystemInfo(
        operating_system=platform.system(),
        distribution=distribution,
        distribution_id=distribution_id,
        kernel=platform.release(),
        architecture=platform.machine(),
        python_version=platform.python_version(),
        is_linux=is_linux,
        is_kali=distribution_id == "kali",
        is_wsl=is_linux and _is_wsl(),
        available_tools={name: shutil.which(name) for name in COMMON_SECURITY_TOOLS},
    )


def get_security_tool_inventory() -> dict[str, bool]:
    """Return availability of the fixed security-tool allowlist without executing programs."""
    return {name: shutil.which(name) is not None for name in COMMON_SECURITY_TOOLS}
