from secagent.actions.system import (
    COMMON_SECURITY_TOOLS,
    get_security_tool_inventory,
    inspect_system,
)


def test_system_inspection_returns_expected_fields() -> None:
    info = inspect_system()
    assert info.operating_system
    assert info.kernel
    assert info.python_version
    assert set(info.available_tools) == set(COMMON_SECURITY_TOOLS)


def test_security_tool_inventory_uses_only_fixed_allowlist(monkeypatch) -> None:
    checked: list[str] = []

    def fake_which(name: str) -> str | None:
        checked.append(name)
        return f"/usr/bin/{name}" if name in {"nmap", "httpx"} else None

    monkeypatch.setattr("secagent.actions.system.shutil.which", fake_which)

    inventory = get_security_tool_inventory()

    assert inventory == {
        "nmap": True,
        "nuclei": False,
        "whatweb": False,
        "httpx": True,
    }
    assert checked == list(COMMON_SECURITY_TOOLS)
