import json
from datetime import UTC, datetime, timedelta

import pytest

from secagent.actions.scope_manager import (
    ScopeConfigurationError,
    ScopeManager,
    get_active_scope,
    validate_target_in_active_scope,
)
from secagent.config import Settings


def test_scope_is_normalized_persisted_and_expires(tmp_path) -> None:
    manager = ScopeManager(tmp_path / "scope.json")

    scope = manager.activate(("EXAMPLE.com", "192.0.2.0/24"), duration_hours=12)
    loaded = manager.load()

    assert loaded is not None
    assert loaded.targets == ("example.com", "192.0.2.0/24")
    assert loaded.created_at == scope.created_at
    assert loaded.expires_at == scope.expires_at
    assert loaded.is_active


def test_scope_rejects_out_of_scope_targets(tmp_path) -> None:
    manager = ScopeManager(tmp_path / "scope.json")
    scope = manager.activate(("example.com",))

    assert scope.validate("https://example.com/login") == "example.com"
    with pytest.raises(ValueError, match="outside the configured scope"):
        scope.validate("api.example.com")


def test_expired_scope_is_not_active(tmp_path) -> None:
    path = tmp_path / "scope.json"
    now = datetime.now(UTC)
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "targets": ["example.com"],
                "created_at": (now - timedelta(hours=2)).isoformat(),
                "expires_at": (now - timedelta(hours=1)).isoformat(),
            }
        ),
        encoding="utf-8",
    )

    scope = ScopeManager(path).load()

    assert scope is not None
    assert not scope.is_active


@pytest.mark.parametrize("duration", [0, -1, 169])
def test_scope_rejects_invalid_duration(tmp_path, duration: int) -> None:
    with pytest.raises(ValueError, match="between 1 and 168"):
        ScopeManager(tmp_path / "scope.json").activate(("example.com",), duration)


def test_scope_rejects_empty_targets(tmp_path) -> None:
    with pytest.raises(ValueError, match="At least one"):
        ScopeManager(tmp_path / "scope.json").activate(())


def test_corrupt_scope_file_fails_closed(tmp_path) -> None:
    path = tmp_path / "scope.json"
    path.write_text("{invalid", encoding="utf-8")

    with pytest.raises(ScopeConfigurationError):
        ScopeManager(path).load()


def test_agent_scope_tools_read_only_and_enforce_scope(tmp_path, monkeypatch) -> None:
    config = Settings(_env_file=None, data_dir=tmp_path)
    monkeypatch.setattr("secagent.config.settings", config)
    manager = ScopeManager(tmp_path / "scope.json")

    assert get_active_scope()["active"] is False
    assert validate_target_in_active_scope("example.com")["allowed"] is False

    manager.activate(("example.com",))

    assert get_active_scope()["active"] is True
    assert validate_target_in_active_scope("example.com") == {
        "allowed": True,
        "normalized_target": "example.com",
    }
    assert validate_target_in_active_scope("api.example.com")["allowed"] is False
