from secagent.actions.system import inspect_system


def test_system_inspection_returns_expected_fields() -> None:
    info = inspect_system()
    assert info.operating_system
    assert info.kernel
    assert info.python_version
    assert set(info.available_tools) == {"nmap", "nuclei", "whatweb", "httpx"}
