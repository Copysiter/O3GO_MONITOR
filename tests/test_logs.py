import json

import pytest

from o3go_monitor.log_reader import analyze_logs, event_time


def settings(tmp_path, **extra):
    return {
        "directory": str(tmp_path),
        "source_timezone": "UTC",
        "legacy_timestamps": True,
        "components": {"api": "app.log"},
        "levels": ["WARNING", "ERROR", "CRITICAL", "FATAL"],
        **extra,
    }


def record(
    *,
    ts="2026-12-27T09:30:00Z",
    level="ERROR",
    message="failure",
    event_code="010306",
    event_name="",
    extra=None,
):
    return (
        json.dumps(
            {
                "timestamp": ts,
                "level": level,
                "message": message,
                "event": {"code": event_code, "name": event_name},
                "extra": extra or {},
            }
        )
        + "\n"
    )


def test_unique_key_includes_event_error_type_and_message(tmp_path):
    error = {
        "error": {
            "type": "HTTPException",
            "code": "E1",
            "message": "HTTP request processing failed",
            "http_status": 422,
        }
    }
    lines = [
        record(message="Operation failed", event_code="010307", extra=error),
        record(message="Operation failed", event_code="010307", extra=error),
        record(
            message="Operation failed",
            event_code="010307",
            extra={"error": {**error["error"], "type": "ValidationError"}},
        ),
        record(
            message="Operation failed",
            event_code="010307",
            extra={"error": {**error["error"], "message": "Other failure"}},
        ),
        record(
            message="Other top-level message",
            event_code="010307",
            extra=error,
        ),
        record(
            level="WARNING",
            message="Доступ запрещён",
            event_code="020202",
            extra={"error": {"type": "AccessDenied", "msg": "Токен недействителен"}},
        ),
        record(
            message="Operation failed",
            event_code="010307",
            extra={"error": {**error["error"], "msg": error["error"]["message"]}},
        ),
        record(level="INFO", message="ignored", event_code="000000"),
    ]
    (tmp_path / "app.log").write_text("".join(lines))
    result = analyze_logs(settings(tmp_path))
    assert result["complete"]
    assert result["total"] == 7
    assert result["levels"] == {"ERROR": 6, "WARNING": 1}
    assert len(result["unique"]) == 5
    http = next(item for item in result["unique"] if item["error_type"] == "HTTPException")
    assert http["count"] == 3
    assert http["error_msg"] == "HTTP request processing failed"
    types = {item["error_type"] for item in result["unique"]}
    assert types == {"HTTPException", "ValidationError", "AccessDenied"}
    assert any(item["level"] == "WARNING" for item in result["unique"])


def test_dynamic_uuid_does_not_create_new_type(tmp_path):
    first = "123e4567-e89b-12d3-a456-426614174000"
    second = "123e4567-e89b-12d3-a456-426614174001"
    (tmp_path / "app.log").write_text(
        record(message=f"Order {first} failed")
        + record(message=f"Order {second} failed")
        + record(message="Order 12345678 failed")
        + record(message="Order 12345679 failed")
    )
    result = analyze_logs(settings(tmp_path))
    assert len(result["unique"]) == 2
    messages = {item["message"]: item["count"] for item in result["unique"]}
    assert messages["Order <uuid> failed"] == 2
    assert messages["Order <id> failed"] == 2


def test_only_active_file_is_read_and_timestamp_is_not_filtered(tmp_path):
    (tmp_path / "app.log").write_text(record(ts="2020-01-01T00:00:00Z", message="active-file record"))
    (tmp_path / "app.log.2026-12-27").write_text(record(message="dated archive"))
    (tmp_path / "app.log.gz").write_text(record(message="compressed archive"))
    result = analyze_logs(settings(tmp_path))
    assert [item["message"] for item in result["unique"]] == ["active-file record"]
    assert result["files"][0]["name"] == "app.log"


def test_missing_file_symlink_and_redaction(tmp_path):
    result = analyze_logs(settings(tmp_path))
    assert not result["complete"]
    assert result["errors"]

    outside = tmp_path.parent / "outside.log"
    outside.write_text(record())
    (tmp_path / "app.log").symlink_to(outside)
    result = analyze_logs(settings(tmp_path))
    assert not result["complete"]
    (tmp_path / "app.log").unlink()

    (tmp_path / "app.log").write_text(record(message="password=secret token=abcdef phone +79991234567"))
    event = analyze_logs(settings(tmp_path))["unique"][0]
    assert "secret" not in event["message"]
    assert "abcdef" not in event["message"]
    assert "+79991234567" not in event["message"]


def test_optional_missing_file_and_legacy_multiline_traceback(tmp_path):
    optional = settings(tmp_path, optional_components=["flower"])
    optional["components"]["flower"] = "flower.log"
    (tmp_path / "app.log").write_text(
        "2026-12-23 09:00:00.123 [ERROR] worker - Failed\nTraceback:\nValueError: example\n"
    )
    result = analyze_logs(optional)
    assert result["complete"]
    assert {file["component"] for file in result["files"]} == {"api"}
    event = result["unique"][0]
    assert event["level"] == "ERROR"
    assert event["exception"] == "ValueError"
    assert "ValueError: example" in event["traceback"]
    with pytest.raises(ValueError):
        event_time("2026-12-23T01:00:00.%fZ", "UTC", False)


def test_error_cause_types_are_part_of_key(tmp_path):
    first = record(extra={"error": {"type": "HTTPException", "cause_types": ["ConnectError"]}})
    second = record(extra={"error": {"type": "HTTPException", "cause_types": ["TimeoutError"]}})
    (tmp_path / "app.log").write_text(first + second)
    result = analyze_logs(settings(tmp_path))
    assert len(result["unique"]) == 2
    assert {item["cause_types"] for item in result["unique"]} == {
        "ConnectError",
        "TimeoutError",
    }
