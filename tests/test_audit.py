import json

from secagent.actions.audit import AuditLogger


def test_audit_log_redacts_sensitive_fields(tmp_path) -> None:
    path = tmp_path / "logs" / "audit.jsonl"
    AuditLogger(path).record(
        "config.update",
        "success",
        details={"api_key": "do-not-store", "nested": {"password": "hidden", "status": "ok"}},
    )

    event = json.loads(path.read_text(encoding="utf-8"))
    assert event["details"]["api_key"] == "[REDACTED]"
    assert event["details"]["nested"]["password"] == "[REDACTED]"
    assert event["details"]["nested"]["status"] == "ok"
