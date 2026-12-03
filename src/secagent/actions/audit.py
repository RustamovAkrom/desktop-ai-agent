"""Append-only JSONL audit events for application-level actions."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SENSITIVE_KEY_PARTS = (
    "password",
    "secret",
    "token",
    "api_key",
    "authorization",
    "cookie",
)


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: (
                "[REDACTED]"
                if any(part in str(key).lower() for part in _SENSITIVE_KEY_PARTS)
                else _redact(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, tuple):
        return [_redact(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


class AuditLogger:
    def __init__(self, path: Path) -> None:
        self.path = path

    def record(
        self,
        action: str,
        outcome: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Write a timestamped event. Sensitive fields are redacted recursively."""
        if not action.strip() or not outcome.strip():
            raise ValueError("Audit action and outcome must be non-empty")

        event = {
            "timestamp": datetime.now(UTC).isoformat(),
            "action": action,
            "outcome": outcome,
            "details": _redact(details or {}),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
