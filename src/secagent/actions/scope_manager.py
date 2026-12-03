"""Persistent, expiring target scope for authorized assessments."""

import json
import os
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from secagent.actions.target_scope import TargetScope, TargetNotAllowedError


class ScopeConfigurationError(RuntimeError):
    """Raised when the persisted target scope is invalid or cannot be read."""


@dataclass(frozen=True, slots=True)
class ActiveScope:
    targets: tuple[str, ...]
    created_at: datetime
    expires_at: datetime

    @property
    def is_active(self) -> bool:
        return datetime.now(UTC) < self.expires_at

    def validate(self, target: str) -> str:
        if not self.is_active:
            raise TargetNotAllowedError("The configured target scope has expired")
        return TargetScope(self.targets).validate(target)


class ScopeManager:
    """Read and atomically update the explicitly authorized target allowlist."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def activate(self, targets: tuple[str, ...], duration_hours: int = 24) -> ActiveScope:
        if not 1 <= duration_hours <= 168:
            raise ValueError("Scope duration must be between 1 and 168 hours")
        if not targets:
            raise ValueError("At least one explicit target is required")

        normalized = TargetScope(targets).allowed_targets
        now = datetime.now(UTC)
        scope = ActiveScope(
            targets=normalized,
            created_at=now,
            expires_at=now + timedelta(hours=duration_hours),
        )
        payload = {
            "version": 1,
            "targets": list(scope.targets),
            "created_at": scope.created_at.isoformat(),
            "expires_at": scope.expires_at.isoformat(),
        }
        self._write_atomic(payload)
        return scope

    def load(self) -> ActiveScope | None:
        if not self.path.exists():
            return None
        try:
            payload: Any = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or payload.get("version") != 1:
                raise ValueError("Unsupported scope file format")
            targets = payload.get("targets")
            if not isinstance(targets, list) or not targets or not all(
                isinstance(item, str) for item in targets
            ):
                raise ValueError("Scope targets must be a non-empty string list")
            created_at = datetime.fromisoformat(payload["created_at"])
            expires_at = datetime.fromisoformat(payload["expires_at"])
            if created_at.tzinfo is None or expires_at.tzinfo is None:
                raise ValueError("Scope timestamps must include a timezone")
            normalized = TargetScope(tuple(targets)).allowed_targets
            scope = ActiveScope(normalized, created_at, expires_at)
            if scope.expires_at <= scope.created_at:
                raise ValueError("Scope expiry must be later than its creation time")
            return scope
        except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ScopeConfigurationError(
                f"Unable to load target scope from {self.path}"
            ) from exc

    def clear(self) -> bool:
        try:
            self.path.unlink()
        except FileNotFoundError:
            return False
        return True

    def _write_atomic(self, payload: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as stream:
                temp_path = stream.name
                json.dump(payload, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            if os.name != "nt":
                os.chmod(temp_path, 0o600)
            os.replace(temp_path, self.path)
        except OSError as exc:
            raise ScopeConfigurationError("Unable to persist target scope") from exc
        finally:
            if temp_path and os.path.exists(temp_path):
                os.unlink(temp_path)


def get_active_scope() -> dict[str, Any]:
    """Return the current authorized scope and its expiry without modifying it."""
    from secagent.config import settings

    scope = ScopeManager(settings.data_dir / "scope.json").load()
    if scope is None:
        return {"active": False, "targets": [], "reason": "No target scope configured"}
    if not scope.is_active:
        return {
            "active": False,
            "targets": list(scope.targets),
            "expires_at": scope.expires_at.isoformat(),
            "reason": "The configured target scope has expired",
        }
    return {
        "active": True,
        "targets": list(scope.targets),
        "created_at": scope.created_at.isoformat(),
        "expires_at": scope.expires_at.isoformat(),
    }


def validate_target_in_active_scope(target: str) -> dict[str, Any]:
    """Check one requested host or IP against the active explicit scope; never scans it."""
    from secagent.config import settings

    scope = ScopeManager(settings.data_dir / "scope.json").load()
    if scope is None or not scope.is_active:
        return {"allowed": False, "reason": "No active authorized target scope"}
    try:
        normalized = scope.validate(target)
    except (TargetNotAllowedError, ValueError) as exc:
        return {"allowed": False, "reason": str(exc)}
    return {"allowed": True, "normalized_target": normalized}
